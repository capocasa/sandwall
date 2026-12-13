## Windows dedicated-user + 32-slot restricted-token backend for sandwall.
##
## Concurrent sandboxed processes share a single local Windows account
## (`sandwall`, one password, one WFP egress filter set) while isolating
## their filesystem grants across 32 local groups (`sandwall-0` .. `sandwall-31`):
##
##   1. One-time elevated setup (`3code setup` / `sandwall setup`) creates
##      the `sandwall` user, stores its DPAPI-protected password under
##      `%ProgramData%\sandwall\credentials.dat`, creates the 32 local slot
##      groups with `sandwall` as sole member, strips any legacy `sandwall`
##      user ACEs from user projects/config, and installs the WFP egress fence.
##   2. Each process acquires an exclusive OS-locked slot (`slots.nim`,
##      `dwShareMode = 0`, kernel-released on crash/exit) with sticky project
##      affinity and a per-slot grant ledger.
##   3. `restrictImpl` stamps traverse-only (`FILE_TRAVERSE`, non-inheriting,
##      <5 ms via `SetFileSecurityW`) for `sandwall` on profile ancestors and
##      stamps all project/policy grants onto the active slot's group SID
##      (`sandwall-k`), reconciling against the slot's ledger to revoke stale
##      grants. Read-only paths strictly under a writable root get temporary
##      `FILE_DENY_WRITE` ACEs rolled back in `endRun()`.
##   4. `spawnSandboxed` launches the zero-DLL `sandwall-relay.exe` as
##      `sandwall` via `CreateProcessWithLogonW`. The relay opens the stdio
##      pipe, constructs a `WRITE_RESTRICTED` token via `CreateRestrictedToken`
##      with `SidsToDisable = [all other 31 slot groups]` and
##      `RestrictedSids = [sandwall, sandwall-k, Everyone, S-1-5-12, logonSid]`
##      (blocking `C:\`, `C:\Users\Public`, `C:\ProgramData`, and all sibling
##      projects while keeping MSYS2's signal pipe and `/dev/null` working),
##      sets `TokenDefaultDacl`, and spawns the real child via
##      `CreateProcessAsUserW`.
##   5. An unnamed Job Object with `KILL_ON_JOB_CLOSE` contains the process
##      tree; the WFP fence confines non-loopback egress for `sandwall`.

import std/[os, times]

when defined(windows):
  import std/[winlean, widestrs, strutils, syncio, algorithm]
  import ./acl
  import ./paths
  import ./rules
  import ./slots
  import ./wall/winuser
  import ./wall/quotecmd
  import ./wall/stdio

  # --- FFI ---

  type
    JOBOBJECT_BASIC_LIMIT_INFORMATION = object
      perProcessUserTimeLimit: int64
      perJobUserTimeLimit: int64
      limitFlags: DWORD
      minimumWorkingSetSize: uint
      maximumWorkingSetSize: uint
      activeProcessLimit: DWORD
      affinity: uint
      priorityClass: DWORD
      schedulingClass: DWORD

    IO_COUNTERS = object
      readOperationCount, writeOperationCount, otherOperationCount: uint64
      readTransferCount, writeTransferCount, otherTransferCount: uint64

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION = object
      basicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION
      ioInfo: IO_COUNTERS
      processMemoryLimit: uint
      jobMemoryLimit: uint
      peakProcessMemoryUsed: uint
      peakJobMemoryUsed: uint

  const
    # Job objects
    jobObjectExtendedLimitInformation = 9'i32
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000'i32
    CREATE_BREAKAWAY_FROM_JOB = 0x01000000'i32
    LOGON_WITH_PROFILE = 0x00000001'i32

    # CreateProcessWithLogonW flags (winbase.h)
    CREATE_UNICODE_ENVIRONMENT = 0x00000400'i32
    CREATE_NO_WINDOW = 0x08000000'i32
    STARTF_USESHOWWINDOW = 0x00000001'i32
    SW_HIDE = 0'i32

  proc createJobObjectW(attr: pointer; name: WideCString): Handle {.stdcall,
      dynlib: "kernel32", importc: "CreateJobObjectW".}
  proc setInformationJobObject(job: Handle; infoClass: int32; info: pointer;
      infoLen: DWORD): WINBOOL {.stdcall, dynlib: "kernel32",
      importc: "SetInformationJobObject".}
  proc terminateJobObject(hJob: Handle; uExitCode: int32): WINBOOL {.stdcall,
      dynlib: "kernel32", importc: "TerminateJobObject".}
  proc assignProcessToJobObject(job, process: Handle): WINBOOL {.stdcall,
      dynlib: "kernel32", importc: "AssignProcessToJobObject".}
  proc fail(what: string) {.noinline.} =
    raise newException(OSError,
      "sandwall windows-user: " & what & " failed (error " & $getLastError() & ")")

  # The real 11-argument prototype (no process/thread attribute
  # params, no inherit flag - a hand-written import with
  # CreateProcessAsUserW's shape misaligns the stack and SIGSEGVs, so
  # the signature below matches winbase.h exactly).
  proc createProcessWithLogonW(user, domain, password: WideCString;
      logonFlags: DWORD; appName: WideCString; cmdline: WideCString;
      creationFlags: DWORD; env: pointer; cwd: WideCString;
      si: ptr STARTUPINFO; pi: ptr PROCESS_INFORMATION): WINBOOL {.
      stdcall, dynlib: "advapi32", importc: "CreateProcessWithLogonW".}

  proc getEnvironmentStringsW(): WideCString {.stdcall,
      dynlib: "kernel32", importc: "GetEnvironmentStringsW".}
  proc freeEnvironmentStringsW(env: WideCString): WINBOOL {.stdcall,
      dynlib: "kernel32", importc: "FreeEnvironmentStringsW".}

  proc buildEnvBlockW(): WideCString =
    ## The LIVE process environment (so NIMBOX_OUT_PIPE and the
    ## wall-proxy vars putenv'd by the caller arrive). CPLW with a NULL
    ## env gives the child a fresh block instead: the relay would see
    ## no pipe name and TEMP/TMP would point into the sandwall user's
    ## absent profile. Leaked (a few KB per run; freed at exit).
    getEnvironmentStringsW()

  proc convertStringSidToSidW(str: WideCString; sid: ptr winlean.PSID): WINBOOL
      {.stdcall, dynlib: "advapi32", importc: "ConvertStringSidToSidW".}

  proc setHandleInformation(hObject: winlean.Handle; dwMask,
      dwFlags: DWORD): WINBOOL {.stdcall, dynlib: "kernel32",
      importc: "SetHandleInformation".}

  proc localFree(mem: pointer): pointer {.stdcall, dynlib: "kernel32",
      importc: "LocalFree".}

  # --- module state ---

  var userSidCache: winlean.PSID = nil
    ## The sandbox user's SID, resolved once per process.

  var activeLease: slots.SlotLease = slots.SlotLease(slot: -1)
    ## This process's exclusive concurrent slot (`sandwall-0`..`sandwall-31`),
    ## acquired once and held until process exit (kernel releases the lock).

  var relayExePath: string = ""
    ## Path to the zero-DLL `sandwall-relay.exe` launcher (set by caller via
    ## `setRelayExe`, or auto-located next to the current binary).

  var relayGrantedPath: string = ""
    ## Last relay binary path we verified `sandwall` can read+execute.

  proc setRelayExe*(path: string) =
    ## Configure the path to `sandwall-relay.exe` for Windows restricted-token
    ## spawns. Call before `restrict`/`spawnSandboxed`.
    relayExePath = path

  proc activeSlotTempDir*(): string =
    ## Per-slot isolated temp dir for the active Windows sandbox slot, or ""
    ## if no slot has been acquired yet.
    if activeLease.slot >= 0:
      slots.slotTempDir(activeLease.slot)
    else:
      ""

  proc ensureSlotLease(ownerDir: string) =
    if activeLease.slot < 0:
      activeLease = slots.acquireSlot(ownerDir)

  proc resolveRelayExe(): string =
    var found = ""
    if relayExePath.len > 0 and fileExists(relayExePath):
      found = relayExePath
    else:
      let sibling = parentDir(getAppFilename()) / "sandwall-relay.exe"
      if fileExists(sibling):
        found = sibling
    if found.len == 0:
      raise newException(OSError,
        "sandwall windows-user: sandwall-relay.exe not found; " &
        "cannot launch restricted sandbox child")
    if cmpIgnoreCase(relayGrantedPath, found) != 0:
      try:
        discard winuser.grantExecute(found)
      except CatchableError:
        discard
      relayGrantedPath = found
    found

  var denyStamped: seq[string] = @[]
    ## Deny paths stamped this run; rolled back after the child exits.

  var rootListDenyLifted: seq[string] = @[]
    ## Hardened shared root paths (drive roots, Users, ProgramData) whose
    ## `sandwall` DENY FILE_LIST_DIRECTORY ACE was temporarily lifted for a
    ## run that explicitly granted them; restored in endRun().

  var denyPreCreated: seq[string] = @[]
    ## Deny targets that did not exist when the run started and were
    ## materialized (empty) so the DENY ACE has an object to stamp on.
    ## endRun deletes them again when the run leaves them pristine, so
    ## a denied creation leaves the filesystem exactly as it was; a
    ## run that wrote through (a later allow) keeps its content.

  var relayPipe: stdio.RelayPipe
    ## The current run's stdout pipe for the CPLW child; closed by
    ## endRun after the child exits.

  var activeJob: Handle = 0
    ## The current run's KILL_ON_JOB_CLOSE Job. Leaked with the run
    ## (one per run, same lifetime as before); kept addressable so
    ## `interruptActiveRun` can kill the whole sandboxed tree from
    ## another thread (caller timeout / user cancel). Terminating a
    ## stale handle kills an already-dead, empty job: harmless.

  var interruptPending: bool = false
    ## An interrupt that landed before this run's job existed (the
    ## caller cancels during restrict's ACL stamping, which precedes
    ## spawnSandboxed by ~1s). `interruptActiveRun` latches it;
    ## spawnSandboxed fires it right after the child is assigned to
    ## the job, so the cancel is not lost in the setup window.
    ## Consumed (cleared) at that fire, so it cannot leak into the
    ## next run.

  proc interruptActiveRun*() {.gcsafe.} =
    ## Kill the current sandboxed run's process tree. Wakes a caller
    ## blocked in `waitForExit`; the run then unwinds through endRun
    ## (whose pump reap is bounded and never joins a pump that never
    ## connected). Latches when no job exists yet so the run kills
    ## itself as soon as it is spawned (see interruptPending).
    interruptPending = true
    if activeJob != 0:
      discard terminateJobObject(activeJob, 1'i32)

  proc clearInterrupt*() {.gcsafe.} =
    ## Clear any latched pre-spawn interrupt when a caller cancels and
    ## abandons a run before calling `spawnSandboxed` / `runAsSandboxUser`.
    interruptPending = false

  var breakawayDenied = false
    ## Set when the Job we live in rejects CREATE_BREAKAWAY_FROM_JOB
    ## (ERROR_ACCESS_DENIED, no child created). Every later spawn then
    ## omits the flag instead of failing the same way.

  var logonFlagsTried = false
  var logonFlagsCache: DWORD = LOGON_WITH_PROFILE
    ## First spawn logs the sandbox user on with the profile loaded. The
    ## per-user hive is where crypt32/WinHTTP look for a proxy
    ## configuration, and a profileless network logon has none (HKCU
    ## resolves to .DEFAULT), which leaves a proxy-unaware TLS stack
    ## (schannel) fetching CRLs unproxied behind the WFP fence. If the
    ## profile cannot load, log the user on without it instead.

  proc sandboxUserSid*(): winlean.PSID =
    ## Resolve (and cache) the sandbox user's SID from its name.
    if userSidCache == nil:
      let sid = winuser.sidString()
      if sid.len == 0:
        raise newException(OSError,
          "sandwall windows-user: the sandbox user does not exist; " &
          "run `3code sandbox setup` once (elevated)")
      if convertStringSidToSidW(newWideCString(sid),
          addr userSidCache) == 0:
        fail("ConvertStringSidToSidW(sandbox user)")
    userSidCache

  proc ancestorsNeedGrant(path: string): seq[string] =
    ## Ancestors of `path` up to (excluding) the drive root that may
    ## deny the sandbox user traverse. Private profile dirs (C:\Users\
    ## <name>\...) are the practical case; system dirs already grant
    ## Users traverse, and stamping them anyway is harmless but noisy,
    ## so only ancestors under a user profile are stamped.
    result = @[]
    var dir = splitFile(path).dir
    const userProfileRoot = "\\users\\"
    while dir.len > 3 and dir.toLowerAscii.contains(userProfileRoot):
      let parent = splitFile(dir).dir
      if parent.len <= 3: break
      result.add dir
      dir = parent
    # closest-first is irrelevant for grants; keep outermost-first
    result = reversed(result)

  type PlannedGrant = object
    key, path: string
    rights, inherit: DWORD

  proc plan(planned: var seq[PlannedGrant]; path: string;
            rights, inherit: DWORD) =
    ## Record the grant `path` is owed by this run. First role wins: a
    ## path that is both a subtree root and a one-level root keeps the
    ## subtree grant, and a cwd that is already a root keeps the root's
    ## wider one.
    let key = path.toLowerAscii
    if key.len == 0: return
    for g in planned:
      if g.key == key: return
    planned.add PlannedGrant(key: key, path: path, rights: rights,
                             inherit: inherit)

  proc stampAncestors(root: string; userSid: winlean.PSID;
                      plannedKeys: openArray[string];
                      stamped: var seq[string]) =
    ## Traverse-only grants for the `sandwall` user SID on profile ancestors
    ## of `root` not already covered by a planned slot grant. Because
    ## `FILE_TRAVERSE` is non-inheriting, `ensureSidAceExact` uses
    ## `SetFileSecurityW` (<5 ms even on a 114k-file profile dir) and
    ## shares a single traverse ACE across all 32 concurrent slots.
    for anc in ancestorsNeedGrant(root):
      let key = anc.toLowerAscii
      if key in stamped or key in plannedKeys: continue
      stamped.add key
      discard acl.ensureSidAceExact(anc, userSid, DWORD(FILE_TRAVERSE), DWORD(0))

  proc isHardenedSharedRoot(path: string): bool =
    ## True for shared system root directories that `setup` hardens with a
    ## non-inheriting DENY FILE_LIST_DIRECTORY ACE for `sandwall` (drive
    ## roots like `C:\`, `%SystemDrive%\Users`, and `%ProgramData%`).
    ## Never walk these trees with inheritable `(OI)(CI)` ACEs; lift their
    ## `sandwall` list-deny temporarily when the policy explicitly grants them.
    let norm = path.replace('/', '\\').strip(
      leading = false, chars = {'\\'}).toLowerAscii
    if norm.len == 2 and norm[1] == ':':
      return true
    let sysDrive = getEnv("SystemDrive", "C:").strip(
      leading = false, chars = {'\\', '/'}).toLowerAscii
    if sysDrive.len > 0 and norm == sysDrive & r"\users":
      return true
    let progData = getEnv("ProgramData", r"C:\ProgramData").strip(
      leading = false, chars = {'\\', '/'}).toLowerAscii
    if progData.len > 0 and norm == progData:
      return true
    false

  proc isSystemReadOnlyPath(path: string): bool =
    ## True for Windows OS system directories (`C:\Windows`, `C:\Program Files`,
    ## `C:\Program Files (x86)`) and paths beneath them. They are owned by
    ## TrustedInstaller / Administrators and already grant `BUILTIN\Users:(RX)`,
    ## so stamping per-slot RX ACEs would fail with ERROR_ACCESS_DENIED or walk
    ## 100k+ system files while adding no access `sandwall` does not already have.
    let norm = path.replace('/', '\\').strip(
      leading = false, chars = {'\\'}).toLowerAscii
    if norm.len == 0: return false
    let roots = [
      getEnv("SystemRoot", r"C:\Windows"),
      getEnv("ProgramFiles", r"C:\Program Files"),
      getEnv("ProgramFiles(x86)", r"C:\Program Files (x86)"),
      r"C:\Windows",
      r"C:\Program Files",
      r"C:\Program Files (x86)"
    ]
    for raw in roots:
      let r = raw.replace('/', '\\').strip(
        leading = false, chars = {'\\'}).toLowerAscii
      if r.len == 0: continue
      if norm == r or norm.startsWith(r & "\\"):
        return true
    false

  proc addUniquePath(dst: var seq[string]; path: string) =
    let key = path.toLowerAscii
    for existing in dst:
      if existing.toLowerAscii == key: return
    dst.add path

  proc isUnderAny(path: string; roots: openArray[string];
                  strict = false): bool =
    for r in roots:
      if isPathUnder(path, r):
        if not strict or cmpIgnoreCase(path, r) != 0:
          return true
    false

  proc restrictImpl*(writable, read: openArray[string];
                     denied: openArray[string];
                     writableSelf, readSelf, deniedSelf: openArray[string]) =
    ## Plan and apply filesystem ACLs for this process's exclusive slot group
    ## (`sandwall-0` .. `sandwall-31`), reconciling against the slot's grant
    ## ledger so stale grants from prior projects or removed rules are revoked.
    ##
    ## Profile ancestors get traverse-only (`FILE_TRAVERSE`, non-inheriting,
    ## <5 ms via `SetFileSecurityW`) for the `sandwall` user SID. All project
    ## and policy grants target `activeLease.sid` (never the shared `sandwall`
    ## user SID), so concurrent sessions stay read+write isolated.
    let norm = paths.normalize
    let userSid = sandboxUserSid()
    let cwd = norm(getCurrentDir())
    ensureSlotLease(cwd)
    let slotSid = activeLease.sid
    let sharedTemp = norm(getTempDir()).strip(leading = false, chars = {'\\', '/'})
    let slotTemp = norm(slots.slotTempDir(activeLease.slot))

    var planned: seq[PlannedGrant] = @[]
    var writableSubtreeRoots: seq[string] = @[]
    var liftedCandidates: seq[string] = @[]

    for p in writable:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if not dirExists(n) and not fileExists(n): continue
      if sharedTemp.len > 0 and cmpIgnoreCase(n, sharedTemp) == 0:
        # Never walk the shared 28k-file %LOCALAPPDATA%\Temp subtree per slot:
        # give the slot non-inheriting full access on Temp itself (4 ms, lets
        # direct Temp creates inherit TokenDefaultDacl) plus a clean per-slot
        # Temp subdir that TEMP/TMP points to.
        planned.plan(n, acl.FILE_ALL_ACCESS, DWORD(0))
        planned.plan(slotTemp, acl.FILE_ALL_ACCESS,
          DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
        writableSubtreeRoots.add slotTemp
      elif isHardenedSharedRoot(n):
        # Never walk an entire drive root / Users / ProgramData with (OI)(CI).
        # Grant non-inheriting access on the root itself and lift `sandwall`'s
        # root list-deny for the duration of this run.
        planned.plan(n, acl.FILE_ALL_ACCESS, DWORD(0))
        liftedCandidates.addUniquePath(n)
        writableSubtreeRoots.add n
      else:
        planned.plan(n, acl.FILE_ALL_ACCESS,
          DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
        writableSubtreeRoots.add n

    # Always grant the isolated per-slot temp dir so child TEMP/TMP works.
    if slotTemp.len > 0 and dirExists(slotTemp):
      planned.plan(slotTemp, acl.FILE_ALL_ACCESS,
        DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))

    var readSubtree: seq[string] = @[]
    for p in read:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if not dirExists(n) and not fileExists(n): continue
      if isHardenedSharedRoot(n):
        # Shared roots already grant BUILTIN\Users:(RX); lifting `sandwall`'s
        # non-inheriting list-deny exposes read/list without walking the drive,
        # while WRITE_RESTRICTED keeps writes blocked.
        liftedCandidates.addUniquePath(n)
        continue
      if isSystemReadOnlyPath(n):
        # OS system trees already grant BUILTIN\Users:(RX) and are owned by
        # TrustedInstaller/Administrators; skip ACL stamping.
        continue
      readSubtree.add n
      if not isUnderAny(n, writableSubtreeRoots, strict = true):
        planned.plan(n, DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE),
          DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))

    var selfSkip: seq[string] = @[]
    for d in denied:
      let dn = norm(d)
      if dn.len > 0: selfSkip.add dn
    for d in deniedSelf:
      let dn = norm(d)
      if dn.len > 0: selfSkip.add dn
    for p in writableSelf:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if sharedTemp.len > 0 and cmpIgnoreCase(n, sharedTemp) == 0:
        # Never walk 28k+ direct entries in shared %LOCALAPPDATA%\Temp per slot:
        # grant Temp itself non-inheriting full access (4 ms) plus the clean
        # per-slot Temp subdir that child TEMP/TMP points to.
        planned.plan(n, acl.FILE_ALL_ACCESS, DWORD(0))
        planned.plan(slotTemp, acl.FILE_ALL_ACCESS,
          DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
        writableSubtreeRoots.add slotTemp
        continue
      if isHardenedSharedRoot(n):
        planned.plan(n, acl.FILE_ALL_ACCESS, DWORD(0))
        liftedCandidates.addUniquePath(n)
        continue
      for c in selfEntries(n, selfSkip):
        let cn = norm(c)
        if cn.len == 0 or cn == "\\": continue
        if not dirExists(cn) and not fileExists(cn): continue
        planned.plan(cn, acl.FILE_ALL_ACCESS, DWORD(0))
    var readOneLevel: seq[string] = @[]
    for p in readSelf:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if isHardenedSharedRoot(n):
        liftedCandidates.addUniquePath(n)
        continue
      if isSystemReadOnlyPath(n):
        continue
      for c in selfEntries(n, selfSkip):
        let cn = norm(c)
        if cn.len == 0 or cn == "\\": continue
        if not dirExists(cn) and not fileExists(cn): continue
        readOneLevel.add cn
        if not isUnderAny(cn, writableSubtreeRoots, strict = true):
          planned.plan(cn,
            DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE), DWORD(0))

    if cwd.len > 0 and cwd != "\\" and dirExists(cwd):
      planned.plan(cwd, DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE),
        DWORD(0))

    var desiredKeys: seq[string] = @[]
    var desiredPaths: seq[string] = @[]
    for g in planned:
      desiredKeys.add g.key
      desiredPaths.add g.path

    # 1. Traverse-only on profile ancestors for `sandwall` user SID (fast).
    var stampedAnc: seq[string] = @[]
    for g in planned:
      stampAncestors(g.path, userSid, desiredKeys, stampedAnc)

    # 2. Reconcile slot ledger: revoke stale `slotSid` grants no longer in plan.
    slots.reconcileLedger(activeLease, desiredKeys, desiredPaths)

    # 3. Apply planned grants for `slotSid`.
    for g in planned:
      if isHardenedSharedRoot(g.path):
        try:
          discard acl.ensureSidAceExact(g.path, slotSid, g.rights, g.inherit)
        except CatchableError as e:
          stderr.writeLine("sandwall windows-user: could not grant shared root " &
            g.path & " (elevated privileges required): " & e.msg)
      else:
        discard acl.ensureSidAceExact(g.path, slotSid, g.rights, g.inherit)

    # 3b. Temporarily lift `sandwall`'s setup-time DENY FILE_LIST_DIRECTORY ACE
    #     on any hardened shared root explicitly granted by this policy, and
    #     restore it in endRun().
    for r in liftedCandidates:
      var isDenied = false
      for sk in selfSkip:
        if cmpIgnoreCase(r, sk) == 0:
          isDenied = true
          break
      if isDenied: continue
      try:
        if acl.stripSidDenyAces(r, userSid):
          rootListDenyLifted.addUniquePath(r)
      except CatchableError as e:
        stderr.writeLine("sandwall windows-user: could not lift root " &
          "list-deny on " & r & " (elevated privileges required): " & e.msg)

    # 4. Read-only paths sitting under a writable root need an explicit
    #    temporary DENY write/delete ACE for `slotSid` (NTFS unions ALLOWs,
    #    so an explicit RX alone cannot subtract inherited FullControl).
    for n in readSubtree:
      if isUnderAny(n, writableSubtreeRoots, strict = true):
        acl.stampDenyWrite(n, slotSid, inherit = dirExists(n))
        denyStamped.add n
    for n in readOneLevel:
      if isUnderAny(n, writableSubtreeRoots, strict = true):
        acl.stampDenyWrite(n, slotSid, inherit = false)
        denyStamped.add n

    # 5. Per-run DENY narrowing for `slotSid`, rolled back in endRun().
    for d in deniedSelf:
      let dn = norm(d)
      if dn.len == 0 or dn == "\\": continue
      if not dirExists(dn) and not fileExists(dn): continue
      if isSystemReadOnlyPath(dn) or isHardenedSharedRoot(dn):
        try:
          acl.stampAce(dn, slotSid, acl.denyAccess, acl.FILE_ALL_ACCESS, DWORD(0))
          denyStamped.add dn
        except CatchableError as e:
          stderr.writeLine("sandwall windows-user: could not deny protected path " &
            dn & " (elevated privileges required): " & e.msg)
      else:
        acl.stampAce(dn, slotSid, acl.denyAccess, acl.FILE_ALL_ACCESS, DWORD(0))
        denyStamped.add dn

    for d in denied:
      let n = norm(d)
      if n.len == 0 or n == "\\": continue
      if not dirExists(n) and not fileExists(n):
        if not isUnderAny(n, writableSubtreeRoots): continue
        if not dirExists(n.parentDir): continue
        try:
          if splitFile(n).ext.len > 0: writeFile(n, "")
          else: createDir(n)
          denyPreCreated.add(n)
        except CatchableError:
          continue
      let inh =
        if dirExists(n): DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
        else: DWORD(0)
      if isSystemReadOnlyPath(n) or isHardenedSharedRoot(n):
        try:
          acl.stampAce(n, slotSid, acl.denyAccess, acl.FILE_ALL_ACCESS, inh)
          denyStamped.add n
        except CatchableError as e:
          stderr.writeLine("sandwall windows-user: could not deny protected path " &
            n & " (elevated privileges required): " & e.msg)
      else:
        acl.stampAce(n, slotSid, acl.denyAccess, acl.FILE_ALL_ACCESS, inh)
        denyStamped.add n

  proc endRun() =
    ## Unwind one run's side effects: close the stdout pipe and remove the
    ## temporary DENY ACEs stamped for this slot. Both best-effort.
    interruptPending = false
    stdio.closeRelay(relayPipe)
    putenv("NIMBOX_OUT_PIPE", "")
    delEnv("NIMBOX_CMD")
    delEnv("NIMBOX_DISABLE_SIDS")
    if rootListDenyLifted.len > 0:
      let uSid = sandboxUserSid()
      let lifted = rootListDenyLifted
      rootListDenyLifted = @[]
      for p in lifted:
        try:
          acl.stampAce(p, uSid, acl.denyAccess,
            DWORD(acl.FILE_LIST_DIRECTORY), DWORD(0))
        except CatchableError as e:
          stderr.writeLine("sandwall windows-user: root list-deny restore " &
            "failed on " & p & ": " & e.msg)
    if denyStamped.len == 0: return
    let slotSid = if activeLease.slot >= 0: activeLease.sid else: sandboxUserSid()
    let paths = denyStamped
    denyStamped = @[]
    let preCreated = denyPreCreated
    denyPreCreated = @[]
    for p in paths:
      try:
        acl.removeSidDenyAces(p, slotSid)
      except CatchableError as e:
        stderr.writeLine("sandwall windows-user: deny rollback failed on " &
          p & ": " & e.msg)
      if p notin preCreated: continue
      try:
        if fileExists(p):
          if getFileSize(p) == 0'i64: removeFile(p)
        elif dirExists(p):
          var empty = true
          for kind, entry in walkDir(p):
            empty = false
            break
          if empty: removeDir(p)
      except CatchableError: discard

  proc ensureJob(): Handle =
    ## Create an unnamed Job Object with KILL_ON_JOB_CLOSE so the whole
    ## child tree dies with the parent handle.
    let job = createJobObjectW(nil, nil)
    if job == 0: fail("CreateJobObjectW")
    var info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    zeroMem(addr info, sizeof(info))
    info.basicLimitInformation.limitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if setInformationJobObject(job, jobObjectExtendedLimitInformation,
        addr info, DWORD(sizeof(info))) == 0:
      discard closeHandle(job)
      fail("SetInformationJobObject")
    job

  proc spawnSandboxed*(cmd: openArray[string]): Handle =
    ## Run `cmd` as the sandbox user via CreateProcessWithLogonW inside
    ## a KILL_ON_JOB_CLOSE Job. Returns the process handle.
    ## CreateProcessWithLogonW cannot inherit pipe handles across the
    ## logon boundary (and CreateProcessAsUserW needs privileges the
    ## non-elevated caller lacks, error 1314), so the command line is
    ## prefixed with `<self> stdio-relay`: a named pipe
    ## (everyone DACL) is handed over via the environment, the relay
    ## opens it by name, installs it as its stdio, and spawns the
    ## real CMD with ordinary handle inheritance. The parent pumps the
    ## pipe into its own stdio from a background thread.
    ## The WFP fence (keyed on the sandbox user) confines the child to
    ## loopback; the caller points the child at the wall proxy via env
    ## when the policy has host rules. On any failure after the relay
    ## pipe exists, endRun() unwinds it.
    if cmd.len == 0:
      raise newException(ValueError, "sandwall.spawnSandboxed: empty command")
    let (ok, password) = winuser.loadSandwallCred()
    if not ok:
      raise newException(OSError,
        "sandwall windows-user: no stored credentials; " &
        "run `3code sandbox setup` once (elevated)")
    discard sandboxUserSid()  # fail fast when setup never ran
    # Stamp THIS process's winsta/desktop so user32 children of CPLW
    # can init. Setup may have granted a different session's objects.
    let deskRc = winuser.grantCurrentDesktop(winuser.sandwallUserName)
    if deskRc != 0:
      raise newException(OSError,
        "sandwall windows-user: grantCurrentDesktop failed (error " &
        $deskRc & ")")
    let job = ensureJob()
    # The Job handle must outlive the child for KILL_ON_JOB_CLOSE; we
    # leak it into this process (one Job per run, freed at exit).
    activeJob = job
    let tag = $epochTime() & "-" & $getCurrentProcessId()
    relayPipe = stdio.createRelayPipe(tag)
    try:
      putenv("NIMBOX_OUT_PIPE", relayPipe.childName)
      ensureSlotLease(paths.normalize(getCurrentDir()))
      let relayExe = resolveRelayExe()
      putenv("NIMBOX_CMD", quoteCmdLine(cmd))
      putenv("NIMBOX_DISABLE_SIDS", activeLease.disableSids)
      # CreateProcessWithLogonW caps lpCommandLine at 1024 chars, so the
      # disabled slot SID list travels via NIMBOX_DISABLE_SIDS (like NIMBOX_CMD).
      let wrapped = quoteCmdLine([relayExe, relayPipe.childName,
        activeLease.sidStr])
      let cmdW = newWideCString(wrapped)
      let userW = newWideCString(winuser.sandwallUserName)
      let domW = newWideCString(".")
      let pwW = newWideCString(password)
      let cwdW = newWideCString(getCurrentDir())
      var si: STARTUPINFO
      zeroMem(addr si, sizeof(si))
      si.cb = DWORD(sizeof(si))
      si.dwFlags = STARTF_USESHOWWINDOW
      si.wShowWindow = int16(SW_HIDE)
      var pi: PROCESS_INFORMATION
      zeroMem(addr pi, sizeof(pi))
      # Point child TEMP/TMP/TMPDIR at the isolated per-slot temp dir while
      # snapshotting the live environment block, then restore the parent env.
      let slotTemp = slots.slotTempDir(activeLease.slot)
      let hadTemp = existsEnv("TEMP")
      let prevTemp = getEnv("TEMP")
      let hadTmp = existsEnv("TMP")
      let prevTmp = getEnv("TMP")
      let hadTmpDir = existsEnv("TMPDIR")
      let prevTmpDir = getEnv("TMPDIR")
      if slotTemp.len > 0:
        putenv("TEMP", slotTemp)
        putenv("TMP", slotTemp)
        putenv("TMPDIR", slotTemp)
      let envW = buildEnvBlockW()
      if slotTemp.len > 0:
        if hadTemp: putenv("TEMP", prevTemp) else: delEnv("TEMP")
        if hadTmp: putenv("TMP", prevTmp) else: delEnv("TMP")
        if hadTmpDir: putenv("TMPDIR", prevTmpDir) else: delEnv("TMPDIR")
      # A NULL env would hand the child a fresh (nearly empty) block;
      # the live block needs CREATE_UNICODE_ENVIRONMENT or CPLW
      # rejects it with 87. CPLW also defaults to CREATE_NEW_CONSOLE and
      # a cross-logon child cannot inherit ours: without CREATE_NO_WINDOW
      # every sandboxed command flashes its own console window on the
      # desktop. The invisible console is inherited by descendants.
      # BREAKAWAY: sshd/cmd on this host already put us in a Job that
      # forbids nested AssignProcessToJobObject. Without breakaway the
      # child is born into that Job, our assign fails or the child is
      # killed when the parent Job accounts for it. Isolated CPLW
      # probes (no Job) spawn fine. A launcher can instead leave us in
      # a Job that does NOT allow breakaway (PowerShell Start-Process),
      # where the flag itself is a hard ERROR_ACCESS_DENIED before any
      # child exists; there the child stays in that Job (nested jobs
      # are fine on Win8+), so fall back to spawning without it.
      let baseFlags = (if not envW.isNil:
        DWORD(CREATE_UNICODE_ENVIRONMENT) else: 0'i32) or
        DWORD(CREATE_NO_WINDOW)
      # Prefer the profile load (the usual multi-hundred-ms CPLW tax):
      # it is what gives the child a usable HKCU, where crypt32/WinHTTP
      # look for the proxy that a proxy-unaware TLS stack (schannel)
      # needs, and a profileless network logon has no hive of its own.
      # A profile that cannot load degrades to the profileless logon
      # for the rest of the process instead of failing the run.
      var logon: DWORD = if logonFlagsTried: logonFlagsCache
                         else: DWORD(LOGON_WITH_PROFILE)
      let dbg = getEnv("SWDBG")
      var breakaway = not breakawayDenied
      while true:
        let flags = baseFlags or
          (if breakaway: DWORD(CREATE_BREAKAWAY_FROM_JOB) else: 0'i32)
        if dbg.len > 0:
          stderr.writeLine("SWDBG cwd=" & getCurrentDir() & " flags=" & $flags &
            " logon=" & $logon & " pwlen=" & $password.len &
            " cmd=" & cmd.join(" ")[0 ..< min(200, cmd.join(" ").len)])
        if createProcessWithLogonW(userW, domW, pwW, logon, nil, cmdW, flags,
            cast[pointer](envW), cwdW, addr si, addr pi) != 0:
          break
        let err = getLastError()
        if dbg.len > 0:
          stderr.writeLine("SWDBG attempt flags=" & $flags & " err=" & $err)
        if breakaway and err == ERROR_ACCESS_DENIED:
          breakaway = false
          breakawayDenied = true
          continue
        if not logonFlagsTried and logon != 0:
          logon = 0
          continue
        raise newException(OSError,
          "sandwall windows-user: CreateProcessWithLogonW failed (error " &
          $err & ")")
      if not logonFlagsTried:
        logonFlagsTried = true
        logonFlagsCache = logon
      discard closeHandle(pi.hThread)
      if assignProcessToJobObject(job, pi.hProcess) == 0:
        discard closeHandle(pi.hProcess)
        fail("AssignProcessToJobObject")
      if interruptPending:
        interruptPending = false
        discard terminateJobObject(job, 1'i32)
      stdio.pumpRelay(relayPipe)
      pi.hProcess
    except CatchableError:
      endRun()
      raise

  proc waitForExit*(ph: Handle): int =
    ## Block until `ph` exits and return its exit code. Raises on
    ## WaitForSingleObject/GetExitCodeProcess failure. The caller owns
    ## unwinding via endRun (runAsSandboxUser does).
    let w = waitForSingleObject(ph, INFINITE)
    if w == WAIT_FAILED:
      raise newException(OSError,
        "sandwall: WaitForSingleObject failed: " & $getLastError())
    var code: int32 = 0
    if getExitCodeProcess(ph, code) == 0:
      raise newException(OSError,
        "sandwall: GetExitCodeProcess failed: " & $getLastError())
    int(code)

  proc runAsSandboxUser*(cmd: openArray[string]): int =
    ## The whole run in one block: spawn as the sandbox user, wait,
    ## then unwind (pipe close + deny rollback) even when the wait
    ## raises. The ALLOW grants persist (only sandboxed children run as
    ## that user); a lingering DENY would break the next run, so the
    ## rollback is the one thing that must not be skipped.
    let ph = spawnSandboxed(cmd)
    defer: discard closeHandle(ph)
    try:
      waitForExit(ph)
    finally:
      endRun()


proc backendSupported*(): bool =
  ## True when the sandbox user, its 32 concurrent slot groups, and stored
  ## credentials are all in place (even if a newer setup schema version is
  ## available, so existing slot-isolated installs keep confining while
  ## prompting the user to re-run setup).
  when defined(windows):
    try:
      let (ok, _) = winuser.loadSandwallCred()
      ok and winuser.sidString().len > 0 and winuser.slotGroupsReady()
    except CatchableError:
      false
  else:
    false

proc backendName*(): string = "windows-dedicated-user"

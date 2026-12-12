## Windows dedicated-user backend for sandwall.
##
## This replaces both the AppContainer backend and the same-user
## write-restricted-token backend. Neither could hold: the
## AppContainer confines the process to a private object namespace,
## which kills the msys2/cygwin DLL at init, and a same-user
## write-restricted token needs the token user SID in the restricted
## list for msys2's owner-ACL'd signal pipe - which makes every
## user-writable path writable and the sandbox a no-op (verified on
## Windows 11; the same wall Codex hit, openai/codex#17459).
##
## Enforcement model (the Codex "elevated sandbox" shape):
##   1. A one-time elevated setup (`3code sandbox setup`) creates
##      a dedicated local user `sandwall` with a random password
##      stored DPAPI-protected (machine scope) at the machine-wide
##      %ProgramData%\sandwall\credentials.dat (wall/winuser.nim).
##   2. `restrictImpl` stamps an ALLOW ACE for the sandbox USER SID on
##      each writable root (full access) and traverse-only ACEs on the
##      ancestors of every root (private profile dirs deny traverse by
##      default). DENY ACEs for deny-narrowing are stamped on the
##      denied path and rolled back after the run.
##   3. `spawnSandboxed` runs the child as that user via
##      CreateProcessWithLogonW with lpDesktop NULL: with the winsta0
##      + default-desktop ACL grants from setup in place, NULL lets
##      the child init in the caller's desktop; an explicit
##      "winsta0\default" string instead kills console-subsystem
##      children at loader init with 0xC0000142 (verified on Win11
##      26100). The user boundary IS the confinement:
##      the sandbox user can write nowhere except the stamped roots.
##      msys2 survives because the child is a normal user process with
##      a normal namespace and its own logon session.
##   4. An unnamed Job Object with KILL_ON_JOB_CLOSE contains the whole
##      process tree; the child is assigned right after spawn.
##   5. Network: the WFP fence (wfp.nim) blocks non-loopback egress for
##      the sandbox user; the wall proxy enforces the hostname
##      allowlist on loopback. With host rules the proxy env vars are
##      set on the child; without them the fence is left alone.
##
## The ALLOW grants for the user SID are NOT inert (unlike the
## synthetic-SID model): any process running as the sandbox user could
## write the stamped roots. That is exactly the boundary we want - only
## sandboxed children run as that user - so the grants persist across
## runs and idempotent re-stamping is enough. DENY narrowing must roll
## back: a lingering DENY for the sandbox user would break the next
## run's writable root.

import std/[os, times]

when defined(windows):
  import std/[winlean, widestrs, strutils, syncio, algorithm]
  import ./acl
  import ./paths
  import ./rules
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

  var denyStamped: seq[string] = @[]
    ## Deny paths stamped this run; rolled back after the child exits.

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

  proc interruptActiveRun*() {.gcsafe.} =
    ## Kill the current sandboxed run's process tree. Wakes a caller
    ## blocked in `waitForExit`; the run then unwinds through endRun
    ## (whose pump reap is bounded and never joins a pump that never
    ## connected). No-op when no run is active.
    if activeJob != 0:
      discard terminateJobObject(activeJob, 1'i32)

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

  proc isPlanned(planned: seq[PlannedGrant]; key: string): bool =
    for g in planned:
      if g.key == key: return true

  proc stampAncestors(root: string; sid: winlean.PSID;
                      planned: seq[PlannedGrant]; stamped: var seq[string]) =
    ## Traverse grants for the profile ancestors of `root`, so the child
    ## can reach it. An ancestor this run plans a grant for is left to
    ## that grant (see the plan in restrictImpl), and one an earlier root
    ## already walked in this same run is not read again (the default
    ## policy's project root and Temp root share the whole `C:\Users\me`
    ## chain).
    ##
    ## Every other ancestor is forced back to traverse-only. That
    ## narrowing is what keeps the fence honest: an ALLOW stamp outlives
    ## the run (that is what keeps the second command fast), so a run
    ## whose own root was a profile directory - 3code started in
    ## `C:\Users\me` under the default policy's `allow .\` - leaves that
    ## whole directory granted, inherited, for good. Left alone, every
    ## later run in any project could read and write every file under it,
    ## policy or no policy: the fence would be a no-op over the entire
    ## profile. Narrowing also drops the inherited copies the broad ACE
    ## left on the subtree.
    ##
    ## What it must never narrow is an ancestor this same run then grants:
    ## a directory written twice per run with two different rights
    ## (traverse as an ancestor, read+execute as the cwd, full as a
    ## one-level root) makes NTFS reconcile its whole subtree on every
    ## write - 70-95 s per command on a real profile, measured on Windows
    ## 11 - and the second stamp undoes the first, so the same cost lands
    ## again on the next command. See the plan for the fix.
    for anc in ancestorsNeedGrant(root):
      let key = anc.toLowerAscii
      if key in stamped or planned.isPlanned(key): continue
      stamped.add key
      discard acl.ensureSidAceExact(anc, sid, DWORD(FILE_TRAVERSE), DWORD(0))

  proc restrictImpl*(writable, read: openArray[string];
                     denied: openArray[string];
                     writableSelf, readSelf, deniedSelf: openArray[string]) =
    ## Stamp ALLOW ACEs for the sandbox user SID on each writable root
    ## (full access, inherited) and traverse-only ACEs on profile
    ## ancestors so the child can reach the root. `read` paths get an
    ## explicit read+execute stamp: system dirs already grant Users
    ## read, but a readonly path inside a private profile (Temp, home)
    ## is closed to the sandbox user without one. DENY ACEs for
    ## deny-narrowing are stamped for rollback after the run.
    ##
    ## `writableSelf` / `readSelf` are the policy's one-level roots
    ## (written without a trailing separator). An ACE without
    ## inheritance grants the object itself and nothing under it - the
    ## DACL equivalent of a Seatbelt `literal` - so the root and each
    ## direct file entry in it are stamped that way, and the directories
    ## in it are left alone. `deniedSelf` is a non-inheriting DENY ACE on
    ## the path itself.
    ##
    ## Existing ACEs are brought back in line with this run's policy,
    ## not just ORed onto the old ones: ALLOW stamps persist across runs
    ## (re-stamping every root on every command would cost a subtree walk
    ## each time), so a path granted writable by an earlier, wider policy
    ## must be narrowed when the current one grants it less. Every
    ## decision is therefore collected into `planned` first, by the
    ## path's role, and each directory is written once: two stamps that
    ## disagree about one directory cost a subtree reconcile each, on
    ## every single run.
    let norm = paths.normalize
    let sid = sandboxUserSid()
    var planned: seq[PlannedGrant] = @[]

    # A writable rule for a path that does not exist (a build dir not yet
    # created, a typo, a stale profile the policy still names) cannot be
    # stamped: readDacl raises on a missing object and would kill the
    # whole run. Skip it instead. Creation inside the sandbox goes
    # through an allowed ancestor's inheritable ACE, so a writable
    # project root still yields writable new subdirs; with no allowed
    # ancestor the create fails exactly as the deny intends. The same
    # goes for a readonly rule on a path that was never created (a guard
    # on a repo .sandbox): a no-op, not a killed run.
    for p in writable:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if not dirExists(n) and not fileExists(n): continue
      planned.plan(n, acl.FILE_ALL_ACCESS,
        DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
    for p in read:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      if not dirExists(n) and not fileExists(n): continue
      planned.plan(n, DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE),
        DWORD(acl.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
    # One-level roots: the object itself plus the files directly in it,
    # each without inheritance (this object only). The skip list keeps a
    # later one-level deny from being re-granted here.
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
      for c in selfEntries(n, selfSkip):
        let cn = norm(c)
        if cn.len == 0 or cn == "\\": continue
        if not dirExists(cn) and not fileExists(cn): continue
        planned.plan(cn, acl.FILE_ALL_ACCESS, DWORD(0))
    for p in readSelf:
      let n = norm(p)
      if n.len == 0 or n == "\\": continue
      for c in selfEntries(n, selfSkip):
        let cn = norm(c)
        if cn.len == 0 or cn == "\\": continue
        if not dirExists(cn) and not fileExists(cn): continue
        planned.plan(cn, DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE),
          DWORD(0))
    # The spawn hands this process's cwd to the child as its working
    # directory, and that has to work even when no rule names it (a
    # policy without `allow .\`, a launcher started outside its own
    # project). CreateProcessWithLogonW refuses a working directory the
    # new user cannot read with ERROR_DIRECTORY (267) - traverse alone is
    # not enough - so read+execute is planned there, this directory only,
    # no inheritance: it makes the cwd reachable and listable, never
    # writable and never a grant for what is under it. A cwd that IS a
    # root of this run already has a wider grant planned, and that wins.
    let cwd = norm(getCurrentDir())
    if cwd.len > 0 and cwd != "\\" and dirExists(cwd):
      planned.plan(cwd, DWORD(acl.FILE_GENERIC_READ or acl.FILE_GENERIC_EXECUTE),
        DWORD(0))

    # Ancestors first, so a directory this run grants is never first
    # narrowed as someone's ancestor, then the planned grants.
    var stamped: seq[string] = @[]
    for g in planned:
      stampAncestors(g.path, sid, planned, stamped)
    for g in planned:
      # A redundant inherited FILE_ALL_ACCESS stamp walks the subtree and
      # can take minutes under Defender; ensureSidAceExact writes only
      # when the ACE is missing or narrower than this run asks.
      discard acl.ensureSidAceExact(g.path, sid, g.rights, g.inherit)

    for d in deniedSelf:
      let dn = norm(d)
      if dn.len == 0 or dn == "\\": continue
      if not dirExists(dn) and not fileExists(dn): continue
      acl.stampAce(dn, sid, acl.denyAccess, acl.FILE_ALL_ACCESS, DWORD(0))
      denyStamped.add dn

    for d in denied:
      let n = norm(d)
      if n.len == 0 or n == "\\": continue
      # A deny on a not-yet-existing path cannot be stamped - but under
      # an allowed root the child WOULD create it through the parent's
      # inheritable ALLOW, and the deny would never bite (per-file ask
      # rules were shadowed that way: `echo x > vault/out.txt` under
      # allow ./ + ask ./vault/out.txt exited 0 silently). Materialize
      # the target first - a file when it carries an extension, a
      # directory otherwise - stamp the DENY on it, and roll the empty
      # artifact back in endRun. A missing parent keeps the old skip:
      # creating the chain just to deny its leaf changes too much of
      # the tree the user can see.
      if not dirExists(n) and not fileExists(n):
        if not dirExists(n.parentDir): continue
        try:
          if splitFile(n).ext.len > 0: writeFile(n, "")
          else: createDir(n)
          denyPreCreated.add(n)
        except CatchableError:
          continue
      acl.stampAce(n, sid, acl.denyAccess, acl.FILE_ALL_ACCESS)
      denyStamped.add(n)

  proc endRun() =
    ## Unwind one run's side effects: close the stdout pipe (the pump
    ## thread sees EOF and exits, the env var pointed at a dead pipe)
    ## and remove the DENY ACEs stamped for this run. Both best-effort
    ## - cleanup of the rest must not abort on one failure.
    stdio.closeRelay(relayPipe)
    putenv("NIMBOX_OUT_PIPE", "")
    if denyStamped.len == 0: return
    let sid = sandboxUserSid()
    let paths = denyStamped
    denyStamped = @[]
    let preCreated = denyPreCreated
    denyPreCreated = @[]
    for p in paths:
      try:
        acl.removeSidAces(p, sid)
      except CatchableError as e:
        stderr.writeLine("sandwall windows-user: deny rollback failed on " &
          p & ": " & e.msg)
      if p notin preCreated: continue
      # The run started with this path absent. Delete the materialized
      # placeholder again when nothing landed in it (a denied creation
      # must not leave an empty file behind); content written through a
      # grant outlives the run.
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
      # Do not re-exec 3code.exe as the relay: Nim -d:ssl loads libssl
      # at process init, before main, and the sandwall user cannot
      # LoadLibrary the sibling DLLs (verified: child exits 1, parent
      # waits forever). cmd.exe as the CPLW image works (exit 0, writes
      # as sandwall). Attach the named pipe by path so cmd opens it
      # itself; handle inheritance does not cross the logon boundary.
      # Start the pump after CPLW so a client will connect (a pump with
      # no client hangs endRun: ConnectNamedPipe + closeHandle).
      # The inner command travels via the environment, not the command
      # line: quoteCmdLine escapes embedded quotes for the C runtime
      # (\"), which cmd.exe's own parser does not honor. Inline, the
      # nested quotes toggle cmd's quote state and the inner redirects
      # leak out as cmd operators - cmd then tried to resolve the bash
      # script's POSIX path as its own stdin redirect, died with "the
      # network path was not found" before ever opening the output
      # pipe, and the parent's pump parked in ConnectNamedPipe forever
      # (the Windows "tool call holds forever"). With /v:on the
      # !VAR! expansion happens after operator parsing, so the command
      # text reaches the child byte-for-byte. The program token is
      # force-quoted: cmd re-parses the expanded line, and when argv[0]
      # carries no spaces quoteCmdLine leaves it bare - the leading
      # unquoted token then leaves cmd's quote tracking out of step
      # with the \" escapes further right, and every spawn of a
      # space-free bash path (a bundled PortableGit tree) died with
      # "The filename, directory name, or volume label syntax is
      # incorrect" before bash ever ran.
      var quoted = quoteCmdLine(cmd)
      if cmd.len > 0 and cmd[0].len > 0 and '"' notin cmd[0] and
          ' ' notin cmd[0]:
        quoted = "\"" & cmd[0] & "\"" & quoted[cmd[0].len .. ^1]
      putenv("NIMBOX_CMD", quoted)
      let wrapped = "cmd.exe /v:on /c !NIMBOX_CMD! >" &
        relayPipe.childName & " 2>&1"
      let cmdW = newWideCString(wrapped)
      let userW = newWideCString(winuser.sandwallUserName)
      let domW = newWideCString(".")
      let pwW = newWideCString(password)
      let cwdW = newWideCString(getCurrentDir())
      var si: STARTUPINFO
      zeroMem(addr si, sizeof(si))
      si.cb = DWORD(sizeof(si))
      # Belt and suspenders with CREATE_NO_WINDOW below: wShowWindow is
      # what the console host reads when it does create a window. CPLW
      # is documented to default to CREATE_NEW_CONSOLE and older builds
      # ignore CREATE_NO_WINDOW there.
      si.dwFlags = STARTF_USESHOWWINDOW
      si.wShowWindow = int16(SW_HIDE)
      # lpDesktop stays NULL: with the winsta0 + default-desktop ACL
      # grants from setup in place, NULL lets the child init in the
      # caller's desktop. An explicit "winsta0\default" instead made
      # console-subsystem children die at loader init with 0xC0000142
      # (verified on Win11 26100).
      var pi: PROCESS_INFORMATION
      zeroMem(addr pi, sizeof(pi))
      let envW = buildEnvBlockW()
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
  ## True when the sandbox user exists and credentials are readable.
  when defined(windows):
    try:
      let (ok, _) = winuser.loadSandwallCred()
      ok and winuser.sidString().len > 0
    except CatchableError:
      false
  else:
    false

proc backendName*(): string = "windows-dedicated-user"

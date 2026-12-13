## Windows concurrent sandbox slot manager and grant ledger.
##
## Concurrent sandboxed processes share the single `sandwall` Windows user
## (keeping one account, one password, and one WFP rule set) while isolating
## their filesystem grants through 32 local groups (`sandwall-0` .. `sandwall-31`).
## Each process holds an OS-locked slot file (`dwShareMode = 0`, released
## automatically by the Windows kernel on exit or crash) and maintains a
## per-slot ledger of paths stamped for that slot's group SID.
##
## Sticky affinity: a session prefers the unlocked slot whose ledger already
## owns its project directory (0 ACL writes on restart or switching among up
## to 32 active projects), falling back to an empty unlocked slot and then
## the least-recently-used unlocked slot (whose stale grants are revoked
## before the new project's grants are stamped).

when defined(windows):
  import std/[os, strutils, times, winlean, widestrs]
  import ./acl
  import ./wall/winuser

  type
    SlotLease* = object
      slot*: int
      lockHandle: Handle
      sidStr*: string
      disableSids*: string
      sid*: winlean.PSID
      ownerKey*: string
      ledgerPaths*: seq[string]

    LedgerMeta = object
      ownerKey: string
      lastUsed: int64
      paths: seq[string]

  proc createFileW(lpFileName: WideCString; dwDesiredAccess, dwShareMode: DWORD;
      lpSecurityAttributes: pointer; dwCreationDisposition,
      dwFlagsAndAttributes: DWORD; hTemplateFile: Handle): Handle {.stdcall,
      dynlib: "kernel32", importc: "CreateFileW".}

  proc convertStringSidToSidW(str: WideCString; sid: ptr winlean.PSID): WINBOOL
      {.stdcall, dynlib: "advapi32", importc: "ConvertStringSidToSidW".}

  const
    GENERIC_READ = 0x80000000'i32
    GENERIC_WRITE = 0x40000000'i32
    OPEN_ALWAYS = 4'i32
    FILE_ATTRIBUTE_NORMAL = 0x80'i32

  proc slotsDir(): string =
    let base = getEnv("LOCALAPPDATA", getTempDir())
    result = base / "sandwall" / "slots"
    if not dirExists(result):
      createDir(result)

  proc slotLockPath(slot: int): string =
    slotsDir() / ("slot-" & $slot & ".lock")

  proc slotLedgerPath(slot: int): string =
    slotsDir() / ("slot-" & $slot & ".ledger")

  proc slotTempDir*(slot: int): string =
    ## Per-slot isolated temp directory under the invoking user's Temp root.
    ## Avoids stamping 28k-file shared %LOCALAPPDATA%\Temp per slot and keeps
    ## concurrent sessions' temp files isolated from each other.
    let base = getTempDir().strip(leading = false, chars = {'\\', '/'})
    result = base / ("3code-sw-slot-" & $slot)
    if not dirExists(result):
      createDir(result)

  proc tryLockSlot(slot: int): Handle =
    ## Attempt an exclusive OS file lock on `slot`'s lockfile. Returns
    ## INVALID_HANDLE_VALUE when another live process currently holds it.
    let path = slotLockPath(slot)
    createFileW(newWideCString(path), DWORD(GENERIC_READ or GENERIC_WRITE),
      0'i32, nil, DWORD(OPEN_ALWAYS), DWORD(FILE_ATTRIBUTE_NORMAL), 0)

  proc readLedger(slot: int): LedgerMeta =
    let path = slotLedgerPath(slot)
    if not fileExists(path):
      return
    try:
      for raw in readFile(path).splitLines:
        let line = raw.strip()
        if line.len == 0:
          discard
        elif line.startsWith("owner="):
          result.ownerKey = line[6 .. ^1].toLowerAscii
        elif line.startsWith("used="):
          try: result.lastUsed = parseBiggestInt(line[5 .. ^1])
          except ValueError: discard
        elif line.startsWith("path="):
          let p = line[5 .. ^1]
          if p.len > 0:
            result.paths.add p
    except CatchableError:
      discard

  proc writeLedger(slot: int; ownerKey: string; paths: openArray[string]) =
    let path = slotLedgerPath(slot)
    let tmp = path & "." & $getCurrentProcessId() & ".tmp"
    var body = "owner=" & ownerKey.toLowerAscii & "\n"
    body.add "used=" & $int64(epochTime()) & "\n"
    for p in paths:
      body.add "path=" & p & "\n"
    try:
      writeFile(tmp, body)
      moveFile(tmp, path)
    except CatchableError:
      try: writeFile(path, body)
      except CatchableError: discard
      try:
        if fileExists(tmp): removeFile(tmp)
      except CatchableError: discard

  proc parseSidAlloc(sidStr: string): winlean.PSID =
    var sid: winlean.PSID = nil
    if convertStringSidToSidW(newWideCString(sidStr), addr sid) == 0:
      raise newException(OSError,
        "sandwall slots: ConvertStringSidToSidW(" & sidStr & ") failed " &
        "(error " & $getLastError() & ")")
    sid

  proc buildDisableList(allSids: seq[string]; activeSlot: int): string =
    var parts: seq[string] = @[]
    for i, s in allSids:
      if i != activeSlot:
        parts.add s
    parts.join(";")

  proc releaseSlot*(lease: var SlotLease) =
    if lease.lockHandle != 0 and lease.lockHandle != INVALID_HANDLE_VALUE:
      discard closeHandle(lease.lockHandle)
      lease.lockHandle = 0
    lease.slot = -1

  proc acquireSlot*(ownerDir: string): SlotLease =
    ## Acquire an exclusive sandbox slot for `ownerDir`. Prefers an unlocked
    ## slot already owned by `ownerDir`, else an empty unlocked slot, else
    ## the least-recently-used unlocked slot.
    let allSids = winuser.allSlotGroupSidStrings()
    if allSids.len != winuser.sandwallSlotCount:
      let hint =
        if winuser.sidString().len > 0:
          "sandbox setup needs an upgrade (missing slot groups); " &
          "run `3code setup` again (elevated)"
        else:
          "sandbox slot groups are not set up; " &
          "run `3code setup` once (elevated)"
      raise newException(OSError, "sandwall windows-slots: " & hint)

    let ownerKey = ownerDir.toLowerAscii
    var metas = newSeq[LedgerMeta](winuser.sandwallSlotCount)
    for i in 0 ..< winuser.sandwallSlotCount:
      metas[i] = readLedger(i)

    # Candidate priority:
    #   1. Unlocked slot already owned by `ownerKey` (warm hit, 0 revokes)
    #   2. Unlocked empty slot (never used yet, 0 revokes)
    #   3. Unlocked LRU slot (oldest `lastUsed`, revokes stale grants)
    var order: seq[int] = @[]
    for i in 0 ..< winuser.sandwallSlotCount:
      if metas[i].ownerKey == ownerKey:
        order.add i
    for i in 0 ..< winuser.sandwallSlotCount:
      if metas[i].ownerKey.len == 0 and i notin order:
        order.add i
    var rest: seq[int] = @[]
    for i in 0 ..< winuser.sandwallSlotCount:
      if i notin order:
        rest.add i
    # Simple selection sort by ascending lastUsed (N <= 32).
    for i in 0 ..< rest.len:
      var best = i
      for j in i + 1 ..< rest.len:
        if metas[rest[j]].lastUsed < metas[rest[best]].lastUsed:
          best = j
      if best != i:
        swap(rest[i], rest[best])
    for i in rest:
      order.add i

    for slot in order:
      let h = tryLockSlot(slot)
      if h != INVALID_HANDLE_VALUE:
        result = SlotLease(
          slot: slot,
          lockHandle: h,
          sidStr: allSids[slot],
          disableSids: buildDisableList(allSids, slot),
          sid: parseSidAlloc(allSids[slot]),
          ownerKey: ownerKey,
          ledgerPaths: metas[slot].paths
        )
        return

    raise newException(OSError,
      "sandwall windows-slots: all " & $winuser.sandwallSlotCount &
      " concurrent sandbox slots are in use")

  proc reconcileLedger*(lease: var SlotLease; desiredKeys: openArray[string];
                        desiredPaths: openArray[string]) =
    ## Strip `lease.sid`'s ACEs from any previously-granted path that is no
    ## longer in `desiredKeys`, then persist the new ledger.
    for oldPath in lease.ledgerPaths:
      let oldKey = oldPath.toLowerAscii
      if oldKey notin desiredKeys:
        if dirExists(oldPath) or fileExists(oldPath):
          try:
            acl.removeSidAces(oldPath, lease.sid)
          except CatchableError as e:
            stderr.writeLine("sandwall windows-slots: revoke failed on " &
              oldPath & ": " & e.msg)
    lease.ledgerPaths = @desiredPaths
    writeLedger(lease.slot, lease.ownerKey, lease.ledgerPaths)

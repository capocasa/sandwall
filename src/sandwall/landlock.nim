## Low-level Linux Landlock backend for sandwall.
##
## Landlock is a Linux Security Module (kernel 5.13+) that lets any
## unprivileged process restrict its own filesystem access. Once applied to
## a thread, the restriction binds to that thread and all descendants forever:
## you can only ever add *more* rules, never loosen them.
##
## This module is Linux-specific. On other platforms it compiles to no-ops so
## the rest of sandwall stays portable, but the interesting work is here.

const landlockAvailable* = defined(linux)

when defined(linux):
  import std/[oserrors, sets, os, strutils]
  import std/posix except Time
  import ./paths
  import ./rules
  import ./baseline

  # Nim's posix consts only define O_PATH for linux-amd64; everywhere else
  # (arm64, Android) fetch it from the libc header instead.
  when not declared(posix.O_PATH):
    var swOPath {.importc: "O_PATH", header: "<fcntl.h>".}: cint
  template O_PATH: cint =
    when declared(posix.O_PATH): posix.O_PATH else: swOPath

  type AccessFds = distinct uint64

  # The Landlock syscall numbers are stable on every Linux/arch
  # combination (they joined the unified table). Older calls are NOT:
  # prctl is 157 on x86_64 but 167 on arm64/riscv, where 157 is setsid(2).
  # Every arch-dependent call goes through libc instead.
  const
    sysLandlockCreateRuleset = 444
    sysLandlockAddRule = 445
    sysLandlockRestrictSelf = 446
    PR_SET_NO_NEW_PRIVS = 38

    LANDLOCK_CREATE_RULESET_VERSION = 1.cuint

    # Filesystem access rights, in bit order from linux/landlock.h.
    LANDLOCK_ACCESS_FS_EXECUTE = (1'u64 shl 0)
    LANDLOCK_ACCESS_FS_WRITE_FILE = (1'u64 shl 1)
    LANDLOCK_ACCESS_FS_READ_FILE = (1'u64 shl 2)
    LANDLOCK_ACCESS_FS_READ_DIR = (1'u64 shl 3)
    LANDLOCK_ACCESS_FS_REMOVE_DIR = (1'u64 shl 4)
    LANDLOCK_ACCESS_FS_REMOVE_FILE = (1'u64 shl 5)
    LANDLOCK_ACCESS_FS_MAKE_CHAR = (1'u64 shl 6)
    LANDLOCK_ACCESS_FS_MAKE_DIR = (1'u64 shl 7)
    LANDLOCK_ACCESS_FS_MAKE_REG = (1'u64 shl 8)
    LANDLOCK_ACCESS_FS_MAKE_SOCK = (1'u64 shl 9)
    LANDLOCK_ACCESS_FS_MAKE_FIFO = (1'u64 shl 10)
    LANDLOCK_ACCESS_FS_MAKE_BLOCK = (1'u64 shl 11)
    LANDLOCK_ACCESS_FS_MAKE_SYM = (1'u64 shl 12)
    LANDLOCK_ACCESS_FS_REFER = (1'u64 shl 13)
    LANDLOCK_ACCESS_FS_TRUNCATE = (1'u64 shl 14)
    LANDLOCK_ACCESS_FS_IOCTL_DEV = (1'u64 shl 15)

  type
    RulesetAttr {.packed.} = object
      handledAccessFs: uint64
      handledAccessNet: uint64
      scoped: uint64

    PathBeneathAttr {.packed.} = object
      allowedAccess: uint64
      parentFd: cint

  proc syscall(n: clong): clong {.importc: "syscall", header: "<unistd.h>", varargs.}
  proc rawOpen(path: cstring, flags: cint): cint {.importc: "open", header: "<fcntl.h>".}
  proc rawClose(fd: cint): cint {.importc: "close", header: "<unistd.h>".}
  {.push header: "<sys/prctl.h>".}
  proc prctl(option: cint): cint {.importc: "prctl", varargs, discardable.}
  {.pop.}
  template checkErrno(ctx: string) =
    let e = osLastError()
    raise newException(OSError,
      "landlock: " & ctx & " failed (errno=" & $int(e) & ")")

  proc queryAbi(): int =
    ## The kernel's highest supported Landlock ABI version, or -1 when the
    ## kernel has no Landlock at all. Each version added access-rights bits:
    ##   v1 (5.13): execute, read, write, remove, make_*
    ##   v2 (5.19): REFER (rename across dirs)
    ##   v3 (6.2):  TRUNCATE
    ##   v4 (6.7):  IOCTL_DEV
    ## Passing a ruleset attr or a per-rule mask with bits the running kernel
    ## doesn't understand makes the syscall fail with EINVAL, so callers must
    ## mask to the bits their kernel reports.
    let r = syscall(clong sysLandlockCreateRuleset, nil, 0.culong,
                    LANDLOCK_CREATE_RULESET_VERSION.cuint)
    if r < 0: result = -1 else: result = int r

  # Full bitmask of every right sandwall knows, across all ABI versions. This
  # is the upper bound; the kernel-supported subset is computed at restrict()
  # time from queryAbi().
  const allFsRights =
    LANDLOCK_ACCESS_FS_EXECUTE or
    LANDLOCK_ACCESS_FS_WRITE_FILE or
    LANDLOCK_ACCESS_FS_READ_FILE or
    LANDLOCK_ACCESS_FS_READ_DIR or
    LANDLOCK_ACCESS_FS_REMOVE_DIR or
    LANDLOCK_ACCESS_FS_REMOVE_FILE or
    LANDLOCK_ACCESS_FS_MAKE_CHAR or
    LANDLOCK_ACCESS_FS_MAKE_DIR or
    LANDLOCK_ACCESS_FS_MAKE_REG or
    LANDLOCK_ACCESS_FS_MAKE_SOCK or
    LANDLOCK_ACCESS_FS_MAKE_FIFO or
    LANDLOCK_ACCESS_FS_MAKE_BLOCK or
    LANDLOCK_ACCESS_FS_MAKE_SYM or
    LANDLOCK_ACCESS_FS_REFER or
    LANDLOCK_ACCESS_FS_TRUNCATE or
    LANDLOCK_ACCESS_FS_IOCTL_DEV

  proc maskForAbi(abi: int): uint64 =
    ## The rights bits valid for the running kernel's ABI version. Drops the
    ## bits newer than the kernel supports so create_ruleset/add_rule don't
    ## fail with EINVAL on older kernels.
    result = allFsRights
    if abi < 2: result = result and not LANDLOCK_ACCESS_FS_REFER
    if abi < 3: result = result and not LANDLOCK_ACCESS_FS_TRUNCATE
    if abi < 4: result = result and not LANDLOCK_ACCESS_FS_IOCTL_DEV

  # Rights valid only for directories. Landlock rejects add_rule with
  # EINVAL when directory-only bits are set on a file path (device node,
  # regular file, symlink). addRule uses fileRights (the complement) for
  # non-directory paths.
  const dirOnlyRights =
    LANDLOCK_ACCESS_FS_READ_DIR or
    LANDLOCK_ACCESS_FS_REMOVE_DIR or
    LANDLOCK_ACCESS_FS_REMOVE_FILE or
    LANDLOCK_ACCESS_FS_MAKE_CHAR or
    LANDLOCK_ACCESS_FS_MAKE_DIR or
    LANDLOCK_ACCESS_FS_MAKE_REG or
    LANDLOCK_ACCESS_FS_MAKE_SOCK or
    LANDLOCK_ACCESS_FS_MAKE_FIFO or
    LANDLOCK_ACCESS_FS_MAKE_BLOCK or
    LANDLOCK_ACCESS_FS_MAKE_SYM or
    LANDLOCK_ACCESS_FS_REFER

  # Rights valid for a regular file or device node: execute, read, write,
  # truncate, ioctl. REFER is about cross-directory rename and is rejected
  # for files; TRUNCATE and IOCTL_DEV are file-level ops.
  const fileOnlyRights =
    LANDLOCK_ACCESS_FS_EXECUTE or
    LANDLOCK_ACCESS_FS_WRITE_FILE or
    LANDLOCK_ACCESS_FS_READ_FILE or
    LANDLOCK_ACCESS_FS_TRUNCATE or
    LANDLOCK_ACCESS_FS_IOCTL_DEV

  proc readRights(mask: uint64): AccessFds =
    ## The "read" rights bundle: execute + read file + read dir, masked to
    ## what the kernel supports.
    AccessFds(uint64(LANDLOCK_ACCESS_FS_EXECUTE or
                     LANDLOCK_ACCESS_FS_READ_FILE or
                     LANDLOCK_ACCESS_FS_READ_DIR) and mask)

  proc writeRights(mask: uint64): AccessFds =
    ## Everything: full read + all the mutating ops we handle, masked to what
    ## the kernel supports. Granting this to a path makes it fully usable.
    AccessFds(uint64(readRights(mask)) or
              ((allFsRights and not uint64(readRights(allFsRights))) and mask))

  proc openPath(path: string): cint =
    # O_PATH, not O_RDONLY: opening the rule path must not depend on the
    # target being readable. A FIFO would block, a write-only file would
    # EACCES, and /dev/tty ENXIOs without a controlling terminal - and a
    # swallowed add_rule error would silently drop the rule instead.
    result = rawOpen(path, O_PATH or posix.O_CLOEXEC)
    if result < 0: checkErrno("open('" & path & "') O_PATH")

  proc closeFd(fd: cint) =
    if fd >= 0:
      discard rawClose(fd)

  type
    Ruleset = object
      fd: cint
      abi: int
      mask: uint64  # the probed, kernel-accepted access mask

  proc attrSizeForAbi(abi: int): culong =
    # The kernel validates attr_size against its own compiled struct, so
    # passing more bytes than the running ABI knows returns EINVAL. ABI v1
    # has only handledAccessFs (8 bytes), v2 adds handledAccessNet (16),
    # v5 adds scoped (24).
    result = 8.culong
    if abi >= 2: result = 16.culong
    if abi >= 5: result = 24.culong

  proc createRuleset(): Ruleset =
    let abi = queryAbi()
    if abi < 0:
      raise newException(OSError,
        "landlock: kernel does not support landlock (create_ruleset " &
        "version probe failed)")
    let attrSize = attrSizeForAbi(abi)
    # Some kernels report an ABI version but don't actually accept every
    # access right that version implies (e.g. backported ABI bumps missing
    # IOCTL_DEV). create_ruleset with the full mask returns EINVAL on those.
    # The Landlock access rights are contiguous bit 0..N, so the unsupported
    # right is always the highest bit. On EINVAL, shift the mask down one bit
    # (drop the top) and retry. The first successful fd is reused as the
    # ruleset, avoiding a throwaway create+close.
    var mask = maskForAbi(abi)
    var fd: clong = -1
    while mask != 0:
      let attr = RulesetAttr(handledAccessFs: mask,
                             handledAccessNet: 0, scoped: 0)
      fd = syscall(clong sysLandlockCreateRuleset,
                   unsafeAddr attr, attrSize, 0.cuint)
      if fd >= 0: break
      if osLastError() != OSErrorCode(22): checkErrno("create_ruleset")
      mask = mask shr 1
    if fd < 0: checkErrno("create_ruleset")
    result.fd = cint fd
    result.abi = abi
    result.mask = mask

  proc addRule(rs: var Ruleset; path: string; allowed: AccessFds) =
    if rs.fd < 0:
      raise newException(ValueError, "sandwall: ruleset already consumed")
    let pfd = openPath(path)
    try:
      # Landlock rejects add_rule with EINVAL when directory-only rights
      # (READ_DIR, MAKE_*, REMOVE_*, REFER) are set on a non-directory path.
      # O_PATH gives an fd we can fstat to check the type.
      var st: Stat
      var effective = uint64(allowed)
      if fstat(pfd, st) == 0'i32 and not S_ISDIR(st.st_mode):
        effective = effective and fileOnlyRights
      let pb = PathBeneathAttr(allowedAccess: effective, parentFd: pfd)
      const LANDLOCK_RULE_PATH_BENEATH = 1
      let r = syscall(clong sysLandlockAddRule, rs.fd.clong,
                      LANDLOCK_RULE_PATH_BENEATH.clong,
                      unsafeAddr pb, 0.cuint)
      if r < 0: checkErrno("add_rule('" & path & "')")
    finally:
      closeFd(pfd)

  proc setNoNewPrivsEarly*() =
    ## Set NO_NEW_PRIVS before any namespace switch. The flag is sticky
    ## and inherited across unshare(2); apply()'s own call stays as a
    ## no-op re-set for direct backend users. Best effort: apply() still
    ## reports when the flag truly cannot be set.
    discard prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

  proc apply(rs: var Ruleset) =
    if rs.fd < 0:
      raise newException(ValueError, "sandwall: ruleset already consumed")
    let p = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if p < 0: checkErrno("prctl(NO_NEW_PRIVS)")
    let r = syscall(clong sysLandlockRestrictSelf, rs.fd.clong, 0.cuint)
    if r < 0: checkErrno("restrict_self")
    closeFd(rs.fd)
    rs.fd = -1

  proc close(rs: var Ruleset) =
    closeFd(rs.fd)
    rs.fd = -1

proc backendSupported*(): bool = landlockAvailable

proc backendName*(): string = "landlock"

when defined(linux):
  proc restrictImpl*(writable, read, denied: openArray[string];
                     writableSelf, readSelf, deniedSelf:
                       openArray[string];
                     includeBaseline: bool = true) =
    ## Confine the calling thread via a single Landlock domain. Writable
    ## paths get full access, read paths get read + execute, everything else
    ## is denied. When `includeBaseline` is true (default), OS baseline paths
    ## from `baseline.nim` are auto-added and `denied` paths re-close
    ## auto-granted baseline roots (an explicit `deny /etc` in the policy
    ## must beat the baseline's read grant). When `includeBaseline` is false,
    ## only the paths passed by the caller are granted.
    ##
    ## `writableSelf` / `readSelf` are the policy's one-level roots
    ## (written without a trailing separator): the path itself plus the
    ## files directly in it. Landlock has no one-level rule - a path
    ## beneath a directory fd always covers the whole subtree - so the
    ## directory itself gets READ_DIR only (listing it, and as a
    ## documented consequence of Landlock semantics the names in its
    ## subdirectories too) and each direct non-directory entry gets its
    ## own rule. Creating or deleting entries in that directory is not
    ## expressible one level deep and stays denied, as does anything
    ## under a subdirectory. `deniedSelf` only narrows that enumeration
    ## here: a subtree deny is mask.nim's job, and Landlock cannot
    ## subtract a single directory's listing from an allow root.
    var rs = createRuleset()
    try:
      let w = writeRights(rs.mask)
      let r = readRights(rs.mask)
      # Track paths added with write rights so we don't add a redundant
      # read-only rule for the same path (write already includes read). A
      # read-only path added first is still upgraded by a later write rule,
      # since Landlock unions multiple rules for the same path.
      var writeSeen = initHashSet[string]()
      var readSeen = initHashSet[string]()
      if includeBaseline:
        # Auto-add OS-specific baseline paths so sandboxed commands can exec,
        # load shared libraries, read /dev/urandom, and redirect to /dev/null
        # without callers listing them explicitly. Landlock rules union, so a
        # baseline root covering an explicitly denied path cannot simply keep
        # its grant: the root rule is dropped below and each sibling subtree
        # is granted instead (a rule on a dir covers its whole content
        # recursively, so direct children suffice; traversing the denied
        # path's ancestors needs no rule). A deny narrowing a policy rule's
        # own root is mask.nim's job instead.
        for p in denied:
          let dn = paths.normalize(p)
          if dn.len == 0: continue
          # Deny under a policy allow/readonly root is mask.nim's job
          # (bind-mask over the real path, verified). Handle only denies
          # that sit under an auto-granted baseline root, where Landlock
          # union semantics would otherwise leave the grant intact.
          var underPolicy = false
          for w in writable:
            let wn = paths.normalize(w)
            if wn.len > 0 and isPathUnder(dn, wn): underPolicy = true; break
          if not underPolicy:
            for ro in read:
              let rn = paths.normalize(ro)
              if rn.len > 0 and isPathUnder(dn, rn): underPolicy = true; break
          if underPolicy: continue
          for b in baselineRead:
            let bn = paths.normalize(b)
            if bn.len == 0 or not isPathUnder(dn, bn) or dn == bn: continue
            # Landlock dir rules are recursive: the baseline /etc
            # grant is dropped below, and each direct child subtree of
            # the baseline root is granted instead, except the one
            # holding the deny. That makes the carve-out one level deep:
            # a deny nested deeper (deny /etc/ssh/sshd_config) closes the
            # whole top-level subtree (/etc/ssh), since any rule that
            # would cover the nested parent also covers the deny. Document
            # the policy as such; deep denies belong under policy roots
            # (mask.nim) or on baseline children (deny /etc/ssh).
            let rel = dn[bn.len + 1 .. ^1]
            let deniedTop = bn & DirSep & rel.split(DirSep)[0]
            for kind, pc in walkDir(bn):
              let child = paths.normalize(pc)
              if child.len == 0 or child == deniedTop: continue
              if readSeen.containsOrIncl(child): continue
              try: rs.addRule(child, r)
              except OSError: discard
            # Re-grant the root's own listing only: a full read rule on
            # the dir would recursively cover the denied child too, but
            # READ_DIR alone just keeps `ls <root>` working.
            if not readSeen.containsOrIncl(bn):
              try: rs.addRule(bn, AccessFds(uint64(LANDLOCK_ACCESS_FS_READ_DIR) and rs.mask))
              except OSError: discard
        for p in baselineRead:
          let n = paths.normalize(p)
          if n.len == 0 or readSeen.containsOrIncl(n): continue
          var covered = false
          for d in denied:
            let dn = paths.normalize(d)
            if dn.len > 0 and isPathUnder(dn, n): covered = true; break
          if covered: continue
          try: rs.addRule(n, r)
          except OSError: discard
        for p in baselineWrite:
          let n = paths.normalize(p)
          if n.len == 0 or writeSeen.containsOrIncl(n): continue
          try: rs.addRule(n, w)
          except OSError: discard
      for p in writable:
        let n = paths.normalize(p)
        if n.len == 0 or writeSeen.containsOrIncl(n): continue
        try: rs.addRule(n, w)
        except OSError: discard
      for p in read:
        let n = paths.normalize(p)
        if n.len == 0 or readSeen.containsOrIncl(n): continue
        try: rs.addRule(n, r)
        except OSError: discard
      # One-level roots: the object itself, then each direct file entry.
      # The skip list keeps a later one-level deny from being re-granted
      # by this enumeration (a subtree deny under the root is mask.nim's).
      var skip: seq[string] = @[]
      for d in denied:
        let dn = paths.normalize(d)
        if dn.len > 0: skip.add dn
      for d in deniedSelf:
        let dn = paths.normalize(d)
        if dn.len > 0: skip.add dn
      let selfRights = [w, r]
      for i, roots in [writableSelf, readSelf]:
        let rights = selfRights[i]
        for p in roots:
          let n = paths.normalize(p)
          if n.len == 0: continue
          if not dirExists(n):
            # A file (or a path not created yet): one rule is exact.
            if (i == 0 and writeSeen.containsOrIncl(n)) or
                (i == 1 and readSeen.containsOrIncl(n)): continue
            try: rs.addRule(n, rights)
            except OSError: discard
            continue
          if not readSeen.containsOrIncl(n):
            # The directory itself: READ_DIR alone (a full rule here
            # would cover the whole subtree, which the rule did not ask
            # for).
            try:
              rs.addRule(n, AccessFds(uint64(LANDLOCK_ACCESS_FS_READ_DIR) and
                                      rs.mask))
            except OSError: discard
          let seen = if i == 0: addr writeSeen else: addr readSeen
          for c in selfEntries(n, skip):
            if c == n: continue
            let cn = paths.normalize(c)
            if cn.len == 0 or seen[].containsOrIncl(cn): continue
            try: rs.addRule(cn, rights)
            except OSError: discard
      rs.apply()
    except CatchableError:
      rs.close()
      raise

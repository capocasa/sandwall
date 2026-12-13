## Windows ACL primitives for the dedicated-user sandbox backend.
##
## The retired AppContainer backend used to live here (create the
## `sandwall.fs` profile, stamp its SID, roll back after the run); it
## was replaced by rtoken.nim's dedicated-user model in 0.4.0. What
## remains is the shared low-level layer both it and winuser.nim build
## on: the ACCESS_MODE/TRUSTEE/EXPLICIT_ACCESS Win32 types, the
## SetEntriesInAcl/SetNamedSecurityInfo/GetNamedSecurityInfo FFI, and
## the three DACL operations the backends need - stamp an ACE, test
## for an existing ACE, strip a SID's ACEs.
##
## The ACCESS_MODE order matters: DENY_ACCESS=3, REVOKE_ACCESS=4
## (winnt.h); an earlier version swapped them, so a "deny" stamp
## silently REVOKEd (a no-op strip) and deny narrowing under a
## writable root never took (verified on Win11).

when defined(windows):
  import std/winlean except PSID
  import std/[widestrs, os, strutils, syncio]
  import ./wall/winffi
  export winffi.PSID

  # --- ACL stamping FFI (accctrl.h / aclapi.h / winnt.h) ---

  type
    ACCESS_MODE* {.size: sizeof(int32).} = enum
      notUsedAccess = 0
      grantAccess   ## allow
      setAccess
      denyAccess    ## deny (policy narrowing)
      revokeAccess  ## strip all existing ACEs for the trustee
      setAudit
      setAllAudit

    TRUSTEE_FORM {.size: sizeof(int32).} = enum
      trusteeIsSid = 0
      trusteeIsName
      trusteeBadForm
      trusteeIsObjectsAndSid
      trusteeIsObjectsAndName

    TRUSTEE_TYPE* {.size: sizeof(int32).} = enum
      trusteeIsUnknown = 0
      trusteeIsUser
      trusteeIsGroup
      trusteeIsDomain
      trusteeIsAlias
      trusteeIsWellKnownGroup
      trusteeIsDeleted
      trusteeIsInvalid
      trusteeIsComputer

    # {CONTAINER|OBJECT}_INHERIT_ACE (winnt.h).
    # SUB_CONTAINERS_AND_OBJECTS_INHERIT = both bits set.
    Inheritance* = enum
      noInherit = 0x0
      subContainersAndObjectsInherit = 0x3  # CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE

    SE_OBJECT_TYPE {.size: sizeof(int32).} = enum
      seUnknownObjectType = 0
      seFileObject = 1  ## the only one we use

    # Win32 TRUSTEE_W (accctrl.h). Layout verified amd64: 32 bytes,
    # ptstrName at offset 24.
    TRUSTEE_W* {.bycopy.} = object
      pMultipleTrustee: pointer
      multipleTrusteeOperation: int32  # NO_MULTIPLE_TRUSTEE = 0
      trusteeForm: TRUSTEE_FORM
      trusteeType: TRUSTEE_TYPE
      ptstrName: pointer               # PSID when trusteeForm = TRUSTEE_IS_SID

    # Win32 EXPLICIT_ACCESS_W. Layout verified amd64: 48 bytes, trustee at 16.
    EXPLICIT_ACCESS_W* {.bycopy.} = object
      grfAccessPermissions*: DWORD
      grfAccessMode*: ACCESS_MODE
      grfInheritance*: DWORD
      trustee*: TRUSTEE_W

    PACL* = pointer

    SECURITY_DESCRIPTOR {.bycopy.} = object
      data: array[64, byte]

  const
    # SECURITY_INFORMATION flags (winnt.h)
    DACL_SECURITY_INFORMATION* = 0x00000004
    SECURITY_DESCRIPTOR_REVISION = 1'i32
    SE_DACL_AUTO_INHERITED = 0x0400'u16
    SE_DACL_PROTECTED = 0x1000'u16
    SE_DACL_CONTROL_MASK = SE_DACL_AUTO_INHERITED or SE_DACL_PROTECTED

    # File access masks (winnt.h)
    FILE_GENERIC_READ*    = 0x00120089'i32
    FILE_GENERIC_EXECUTE* = 0x001200A0'i32
    FILE_ALL_ACCESS*      = 0x001F01FF'i32
    FILE_LIST_DIRECTORY*  = 0x1'i32
    FILE_TRAVERSE*        = 0x20'i32
    # Write + append + EA/attr write + delete/delete-child + ACL/owner write.
    # Used for temporary DENY ACEs on read-only guards under a writable root.
    FILE_DENY_WRITE*      = 0x000D0156'i32

    # ACL inheritance flags (winnt.h), shared by the stamping callers
    # that do not use the Inheritance enum.
    OBJECT_INHERIT_ACE* = 0x1'i32
    CONTAINER_INHERIT_ACE* = 0x2'i32
    SUB_CONTAINERS_AND_OBJECTS_INHERIT* = 0x3'i32
    INHERITED_ACE_FLAG = 0x10'i32
    INHERIT_BITS = DWORD(CONTAINER_INHERIT_ACE) or DWORD(OBJECT_INHERIT_ACE)

  # SetEntriesInAcl merges one or more EXPLICIT_ACCESS into a new ACL. We pass
  # the old ACL as nil so it builds a fresh one from our entries.
  proc setEntriesInAcl*(cCountOfExplicitEntries: DWORD;
      pListOfExplicitEntries: ptr EXPLICIT_ACCESS_W;
      oldAcl: PACL; newAcl: ptr PACL): DWORD {.stdcall, dynlib: "advapi32",
      importc: "SetEntriesInAclW".}

  # SetNamedSecurityInfo takes an object by name (wide) and a SE_OBJECT_TYPE.
  proc setNamedSecurityInfoW*(pObjectName: pointer; objectType: SE_OBJECT_TYPE;
      securityInfo: DWORD; psidOwner: PSID; psidGroup: PSID;
      pDacl: PACL; pSacl: PACL): DWORD {.stdcall, dynlib: "advapi32",
      importc: "SetNamedSecurityInfoW".}

  # GetNamedSecurityInfo reads an existing security descriptor by name. Used
  # to fetch the live DACL before merging into or stripping from it.
  proc getNamedSecurityInfoW*(pObjectName: pointer;
      objectType: SE_OBJECT_TYPE; securityInfo: DWORD;
      psidOwner: ptr PSID; psidGroup: ptr PSID; pDacl: ptr PACL;
      pSacl: ptr PACL; psd: ptr pointer): DWORD {.stdcall, dynlib: "advapi32",
      importc: "GetNamedSecurityInfoW"}

  proc getAce*(acl: PACL; idx: DWORD; ace: ptr pointer): WINBOOL {.stdcall,
      dynlib: "advapi32", importc: "GetAce".}

  proc addAce(acl: PACL; aceRevision, startingAceIndex: DWORD; aceList: pointer;
      aceListLength: DWORD): WINBOOL {.stdcall, dynlib: "advapi32",
      importc: "AddAce".}

  proc initializeSecurityDescriptor(sd: pointer; rev: DWORD): WINBOOL {.stdcall,
      dynlib: "advapi32", importc: "InitializeSecurityDescriptor".}

  proc setSecurityDescriptorDacl(sd: pointer; daclPresent: WINBOOL; dacl: PACL;
      daclDefaulted: WINBOOL): WINBOOL {.stdcall, dynlib: "advapi32",
      importc: "SetSecurityDescriptorDacl".}

  proc getSecurityDescriptorControl(sd: pointer; control: ptr uint16;
      revision: ptr DWORD): WINBOOL {.stdcall, dynlib: "advapi32",
      importc: "GetSecurityDescriptorControl".}

  proc setSecurityDescriptorControl(sd: pointer; controlBitsOfInterest,
      controlBitsToSet: uint16): WINBOOL {.stdcall, dynlib: "advapi32",
      importc: "SetSecurityDescriptorControl".}

  proc setFileSecurityW(fileName: WideCString; secInfo: DWORD;
      sd: pointer): WINBOOL {.stdcall, dynlib: "advapi32",
      importc: "SetFileSecurityW".}

  # IsEqualSid/EqualSid/RtlEqualMemory are all compiler intrinsics on Windows
  # (none exported from any dll - "could not import"), so compare SIDs in pure
  # Nim: equal length plus a raw byte compare via equalMem.
  # getLengthSid comes from winffi.
  proc sameSid*(a, b: PSID): bool =
    let la = getLengthSid(a)
    if la != getLengthSid(b): return false
    return equalMem(a, b, int(la))

  # --- helpers ---

  proc fail*(what: string) {.noinline.} =
    ## Raise OSError carrying the Win32 error code for the last failed call.
    raise newException(OSError,
      "sandwall windows-acl: " & what & " failed (error " & $getLastError() & ")")

  proc aclDbg*(op, path: string) =
    ## One `SWDBG aclread|aclwrite <path>` line per DACL read and write
    ## when SWDBG is set. A write is the expensive operation here (NTFS
    ## reconciles the whole subtree of an inheritable change, seconds to
    ## minutes on a profile directory), so the write lines are the honest
    ## measure of what this layer costs a run - timings are not.
    if getEnv("SWDBG").len > 0:
      stderr.writeLine("SWDBG acl" & op & " " & path)

  proc buildExplicitAccess*(sid: PSID; mode: ACCESS_MODE; rights: DWORD;
      inheritance: DWORD): EXPLICIT_ACCESS_W =
    ## Construct an EXPLICIT_ACCESS_W for `sid` (TRUSTEE_IS_SID) with the given
    ## access mode, rights, and inheritance flags.
    result = default(EXPLICIT_ACCESS_W)
    result.grfAccessPermissions = rights
    result.grfAccessMode = mode
    result.grfInheritance = inheritance
    result.trustee.pMultipleTrustee = nil
    result.trustee.multipleTrusteeOperation = 0  # NO_MULTIPLE_TRUSTEE
    result.trustee.trusteeForm = trusteeIsSid
    result.trustee.trusteeType = trusteeIsUnknown
    result.trustee.ptstrName = sid

  proc readDacl(path: string; oldDacl: ptr PACL): pointer =
    ## Fetch `path`'s live DACL and security descriptor. The returned
    ## descriptor is LocalAlloc'd by the API; the caller LocalFrees it.
    ## Raises OSError on failure.
    var sd: pointer = nil
    oldDacl[] = nil
    let wpathObj = newWideCString(path)
    let wpath: WideCString = wpathObj
    let rc = getNamedSecurityInfoW(cast[pointer](wpath), seFileObject,
      DACL_SECURITY_INFORMATION, nil, nil, oldDacl, nil, addr sd)
    if rc != 0:
      raise newException(OSError,
        "sandwall windows-acl: GetNamedSecurityInfo failed on " & path &
        " (error " & $rc & ")")
    aclDbg("read", path)
    sd

  proc writeDacl(path: string; acl: PACL) =
    ## Write `acl` as the new DACL for `path`, letting advapi32 propagate
    ## inheritable ACE changes to the subtree. Raises OSError on failure.
    aclDbg("write", path)
    let wpathObj = newWideCString(path)
    let wpath: WideCString = wpathObj
    let rc = setNamedSecurityInfoW(cast[pointer](wpath), seFileObject,
      DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
    if rc != 0:
      raise newException(OSError,
        "sandwall windows-acl: SetNamedSecurityInfo failed on " & path &
        " (error " & $rc & ")")

  proc writeDaclFast(path: string; acl: PACL; origSd: pointer) =
    ## Write `acl` onto `path` itself without advapi32's recursive subtree
    ## propagation, preserving SE_DACL_PROTECTED / SE_DACL_AUTO_INHERITED
    ## from `origSd` so protected profile roots like C:\Users\<me> never lose
    ## their `D:PAI` protection flag. Drops non-inheriting ancestor writes on
    ## a 114k-file profile from ~46 s to <5 ms. Raises OSError on failure.
    aclDbg("write", path)
    var sd: SECURITY_DESCRIPTOR
    if initializeSecurityDescriptor(addr sd,
        DWORD(SECURITY_DESCRIPTOR_REVISION)) == 0:
      fail("InitializeSecurityDescriptor(" & path & ")")
    if setSecurityDescriptorDacl(addr sd, 1, acl, 0) == 0:
      fail("SetSecurityDescriptorDacl(" & path & ")")
    if not origSd.isNil:
      var ctrl: uint16 = 0
      var rev: DWORD = 0
      if getSecurityDescriptorControl(origSd, addr ctrl, addr rev) != 0:
        let keep = ctrl and SE_DACL_CONTROL_MASK
        if setSecurityDescriptorControl(addr sd, SE_DACL_CONTROL_MASK, keep) == 0:
          fail("SetSecurityDescriptorControl(" & path & ")")
    let wpathObj = newWideCString(path)
    let wpath: WideCString = wpathObj
    if setFileSecurityW(wpath, DWORD(DACL_SECURITY_INFORMATION), addr sd) == 0:
      raise newException(OSError,
        "sandwall windows-acl: SetFileSecurityW failed on " & path &
        " (error " & $getLastError() & ")")

  proc writeDaclAuto(path: string; acl: PACL; origSd: pointer; propagate: bool) =
    if propagate:
      writeDacl(path, acl)
    else:
      writeDaclFast(path, acl, origSd)

  proc rebuildDaclWithoutSid(path: string; oldDacl: PACL; sid: PSID;
      filterType: int): tuple[acl: PACL; removed: int; hadInherit: bool] =
    ## Build a fresh ACL copying every ACE from `oldDacl` except explicit
    ## (non-inherited) ACEs for `sid` matching `filterType` (-1 = all,
    ## 0 = ACCESS_ALLOWED only, 1 = ACCESS_DENIED only). Caller deallocs
    ## `result.acl`.
    let aceCount =
      if oldDacl.isNil: 0
      else: int(cast[ptr uint16](cast[uint](oldDacl) + 4)[])
    var keepSize = 0
    for i in 0 ..< aceCount:
      var ace: pointer = nil
      if getAce(oldDacl, DWORD(i), addr ace) == 0: continue
      let aceType = int(cast[ptr uint8](cast[uint](ace) + 0)[])
      let aceFlags = DWORD(cast[ptr uint8](cast[uint](ace) + 1)[])
      let aceSize = int(cast[ptr uint16](cast[uint](ace) + 2)[])
      let aceSid = cast[PSID](cast[pointer](cast[uint](ace) + 8))
      let isExplicitOurs =
        (aceFlags and DWORD(INHERITED_ACE_FLAG)) == 0 and
        sameSid(aceSid, sid) and
        (filterType < 0 or aceType == filterType)
      if isExplicitOurs:
        inc result.removed
        if (aceFlags and INHERIT_BITS) != 0:
          result.hadInherit = true
      else:
        keepSize += aceSize
    let newSize = 8 + keepSize
    let newAcl = cast[PACL](alloc0(newSize))
    cast[ptr uint8](newAcl)[] = 2  # ACL_REVISION
    cast[ptr uint16](cast[uint](newAcl) + 2)[] = uint16(newSize)
    cast[ptr uint16](cast[uint](newAcl) + 4)[] = 0
    for i in 0 ..< aceCount:
      var ace: pointer = nil
      if getAce(oldDacl, DWORD(i), addr ace) == 0: continue
      let aceType = int(cast[ptr uint8](cast[uint](ace) + 0)[])
      let aceFlags = DWORD(cast[ptr uint8](cast[uint](ace) + 1)[])
      let aceSize = DWORD(cast[ptr uint16](cast[uint](ace) + 2)[])
      let aceSid = cast[PSID](cast[pointer](cast[uint](ace) + 8))
      let isExplicitOurs =
        (aceFlags and DWORD(INHERITED_ACE_FLAG)) == 0 and
        sameSid(aceSid, sid) and
        (filterType < 0 or aceType == filterType)
      if not isExplicitOurs:
        if addAce(newAcl, DWORD(2), DWORD(-1), ace, aceSize) == 0:
          dealloc(newAcl)
          raise newException(OSError,
            "sandwall windows-acl: AddAce(rebuild) failed on " & path &
            " (error " & $getLastError() & ")")
    result.acl = newAcl

  proc mergeDaclEntry(path: string; sid: PSID; mode: ACCESS_MODE;
      rights: DWORD; inheritance: DWORD) =
    ## Merge one EXPLICIT_ACCESS into `path`'s live DACL (grant or deny).
    ## Non-inheriting writes use SetFileSecurityW to skip subtree walks.
    var oldDacl: PACL = nil
    let sd = readDacl(path, addr oldDacl)
    defer: localFree(sd)
    var ea = buildExplicitAccess(sid, mode, rights, inheritance)
    var newAcl: PACL = nil
    let rc = setEntriesInAcl(1, addr ea, oldDacl, addr newAcl)
    if rc != 0:
      raise newException(OSError,
        "sandwall windows-acl: SetEntriesInAcl failed on " & path &
        " (error " & $rc & ")")
    if getEnv("SWDBG").len > 0:
      stderr.writeLine("SWDBG aclstamp mode=" & $mode & " rights=0x" &
        rights.toHex & " inherit=0x" & inheritance.toHex & " " & path)
    defer: localFree(newAcl)
    writeDaclAuto(path, newAcl, sd, (inheritance and INHERIT_BITS) != 0)

  proc stampAce*(path: string; sid: PSID; mode: ACCESS_MODE;
      rights: DWORD; inheritance = DWORD(subContainersAndObjectsInherit)) =
    ## Add an ACE for `sid` to `path`'s DACL, MERGING into the existing DACL
    ## (preserving the inherited SYSTEM/Administrators grants). Idempotent:
    ## re-stamping the same grant is safe (SetEntriesInAcl merges).
    ## Raises OSError on any failed step.
    mergeDaclEntry(path, sid, mode, rights, inheritance)

  proc stampDenyWrite*(path: string; sid: PSID; inherit = false) =
    ## Stamp a DENY ACE covering write, append, delete, and metadata-edit
    ## rights while keeping read+execute intact (for read-only guards under
    ## a writable root).
    let inh = if inherit: DWORD(SUB_CONTAINERS_AND_OBJECTS_INHERIT) else: DWORD(0)
    mergeDaclEntry(path, sid, denyAccess, DWORD(FILE_DENY_WRITE), inh)

  proc hasSidAce*(path: string; sid: PSID; rights: DWORD;
      inheritance: DWORD): bool =
    ## True when `path`'s DACL already carries an ALLOW ACE for `sid`
    ## covering `rights` with matching `inheritance`. Lets callers skip
    ## a redundant SetNamedSecurityInfoW, which on profile directories
    ## costs seconds (NTFS walks the subtree reconciling inheritable
    ## ACEs even when nothing changes).
    var oldDacl: PACL = nil
    let sd = readDacl(path, addr oldDacl)
    defer: localFree(sd)
    if oldDacl.isNil: return false
    let aceCount = int(cast[ptr uint16](cast[uint](oldDacl) + 4)[])
    for i in 0 ..< aceCount:
      var ace: pointer = nil
      if getAce(oldDacl, DWORD(i), addr ace) == 0: continue
      if cast[ptr uint8](cast[uint](ace) + 0)[] != 0: continue
      let aceMask = cast[ptr DWORD](cast[uint](ace) + 4)[]
      let aceSid = cast[PSID](cast[pointer](cast[uint](ace) + 8))
      if not sameSid(aceSid, sid): continue
      const genericAll = 0x10000000'i32
      if (aceMask and genericAll) == DWORD(genericAll): return true
      if (aceMask and rights) != rights: continue
      discard inheritance
      return true
    false

  proc removeSidAcesFiltered(path: string; sid: PSID; filterType: int): bool =
    var oldDacl: PACL = nil
    let sd = readDacl(path, addr oldDacl)
    defer: localFree(sd)
    let built = rebuildDaclWithoutSid(path, oldDacl, sid, filterType)
    defer: dealloc(built.acl)
    if built.removed == 0:
      return false
    writeDaclAuto(path, built.acl, sd, built.hadInherit)
    true

  proc removeSidAces*(path: string; sid: PSID) =
    ## Strip every explicit ACE whose trustee SID equals `sid` from `path`'s
    ## DACL. No-op (0 writes) when `sid` has no explicit ACE on `path`. Uses
    ## SetFileSecurityW when no removed ACE was inheritable.
    discard removeSidAcesFiltered(path, sid, -1)

  proc removeSidAllowAces*(path: string; sid: PSID) =
    ## Strip only explicit ACCESS_ALLOWED ACEs for `sid`, leaving any DENY
    ## ACEs untouched.
    discard removeSidAcesFiltered(path, sid, 0)

  proc removeSidDenyAces*(path: string; sid: PSID) =
    ## Strip only explicit ACCESS_DENIED ACEs for `sid`, leaving any ALLOW
    ## ACEs untouched. Used for per-run DENY rollback.
    discard removeSidAcesFiltered(path, sid, 1)

  proc stripSidDenyAces*(path: string; sid: PSID): bool =
    ## Strip only explicit ACCESS_DENIED ACEs for `sid`, returning true when
    ## at least one DENY ACE was removed.
    removeSidAcesFiltered(path, sid, 1)

  proc ensureSidAceExact*(path: string; sid: PSID; rights: DWORD;
      inheritance: DWORD): bool =
    ## Make `sid`'s explicit ALLOW ACE on `path` grant exactly `rights` with
    ## `inheritance`, and nothing more. Performs at most ONE DACL write, and
    ## uses SetFileSecurityW (no subtree walk) whenever neither any removed
    ## ACE nor the new ACE is inheritable. Returns true when the DACL changed.
    var oldDacl: PACL = nil
    let sd = readDacl(path, addr oldDacl)
    defer: localFree(sd)
    var exact = false
    var broader = false
    if not oldDacl.isNil:
      let aceCount = int(cast[ptr uint16](cast[uint](oldDacl) + 4)[])
      for i in 0 ..< aceCount:
        var ace: pointer = nil
        if getAce(oldDacl, DWORD(i), addr ace) == 0: continue
        if cast[ptr uint8](cast[uint](ace) + 0)[] != 0: continue  # ALLOW only
        let aceSid = cast[PSID](cast[pointer](cast[uint](ace) + 8))
        if not sameSid(aceSid, sid): continue
        let aceMask = cast[ptr DWORD](cast[uint](ace) + 4)[]
        let aceFlags = DWORD(cast[ptr uint8](cast[uint](ace) + 1)[])
        if (aceFlags and DWORD(INHERITED_ACE_FLAG)) != 0: continue
        if (aceMask and not rights) != 0 or
            (aceFlags and INHERIT_BITS) != (inheritance and INHERIT_BITS):
          broader = true
        elif (aceMask and rights) == rights:
          exact = true
    if exact and not broader:
      return false
    let built = rebuildDaclWithoutSid(path, oldDacl, sid, 0)
    defer: dealloc(built.acl)
    var ea = buildExplicitAccess(sid, grantAccess, rights, inheritance)
    var newAcl: PACL = nil
    let rc = setEntriesInAcl(1, addr ea, built.acl, addr newAcl)
    if rc != 0:
      raise newException(OSError,
        "sandwall windows-acl: SetEntriesInAcl failed on " & path &
        " (error " & $rc & ")")
    if getEnv("SWDBG").len > 0:
      stderr.writeLine("SWDBG aclstamp mode=grantAccess rights=0x" &
        rights.toHex & " inherit=0x" & inheritance.toHex & " " & path)
    defer: localFree(newAcl)
    let needPropagate = built.hadInherit or ((inheritance and INHERIT_BITS) != 0)
    writeDaclAuto(path, newAcl, sd, needPropagate)
    true

proc backendSupported*(): bool =
  when defined(windows): true else: false

proc backendName*(): string = "windows-acl"

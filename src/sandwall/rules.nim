## rules: the sandwall policy file format, parser, and rule model.
##
## A policy is a tiny ordered DSL, one rule per line: an access word,
## arbitrary whitespace, and a target. Blank lines and `#` comments are
## skipped; unrecognised lines are skipped silently so a half-edited
## file still loads its valid rules.
##
## Access words:
##
##   allow    allow    - writable path, or connectable host
##   deny     deny     - no read, no write, no connect
##   readonly readonly - read + execute (path targets only)
##   ask      ask      - enforced exactly like deny, but flagged so a
##                       consumer can offer the user a one-time approval
##                       (3code's bash tool prompts and, on approval,
##                       rewrites the policy to allow). Consumers that
##                       never ask see a plain deny.
##   readask  readask  - enforced exactly like readonly, but flagged so a
##                       consumer can offer an approval for the write
##                       that the read-only fence denied: reads need no
##                       question, a write asks again instead of being a
##                       hard denial (3code grants it on a read ask, so
##                       the next write to the same path is another ask).
##                       Consumers that never ask see a plain readonly.
##
## A verb only matches at a word boundary (end of line or whitespace
## after it), so hostnames that begin with the same letters
## (`deny.corp.internal`) stay host rules.
##
## Depth, by trailing separator:
##
##   ./     the project dir AND everything under it
##   .      the project dir itself and the files directly in it; the
##          directories in it are not covered
##   /      every directory (the root itself has no "no subdirs" form)
##   /home  the home dir itself and the files directly in it
##   /home/ the home dir and everything under it
##
## So `ask /` + `deny ~` denies the home dir itself while the
## directories in it stay merely unmentioned (ask), and `ask /` +
## `allow ~` lets a tool read the files sitting in the home dir without
## opening the directories in it. A rule without a trailing separator
## covers the path it names plus the entries directly inside it that are
## not directories (a candidate that does not exist yet counts as a
## file); a rule with one covers the whole subtree. A bare access word
## with no target is the project dir itself, one level, like `.`.
##
## Path rules are matched in-process (`checkPath`). The OS backends
## express one-level grants by granting the path itself plus each direct
## file entry (see `selfEntries`); what no kernel primitive can express -
## "create or delete in this directory but not under its subdirectories"
## - stays denied there.
##
## Target classification, by first character:
##
##   /            absolute path (POSIX), or all drives on Windows
##   *:\          all drives and network shares (Windows; also *:/, *:)
##   \\           Windows UNC share (e.g. \\server\share)
##   X:           absolute path (Windows drive, e.g. C:\work)
##   ~            home-dir path (~/ or ~\)
##   .            path relative to the project dir (`./foo` or `.\foo`);
##                a bare access word with no target means the project dir
##                itself (one level, like `.`)
##   $            dynamic directory token: `$tmp`, `$usertmp`, `$config`,
##                `$data`, `$cache`, `$state`, `$bin`, `$repo`, bare or
##                with a subpath (`$cache/pip`, `$repo/build`); resolved
##                per OS when the policy is parsed (see
##                `resolveDynamicDir`) and skipped when unresolvable
##                (unknown name, or `$repo` outside a git repository)
##   (else)       host rule: hostname, IPv4, or IPv6 address, with an
##                optional :port suffix (host:443, [::1]:8080). No port
##                means all ports (stored as port 0). A bare word is a
##                host, never a path; targets that fail host validation
##                are dropped
##
## `allow *` is special: a host rule matching all networks, i.e. "no
## network restrictions".
##
## A `$var` target is resolved to an absolute path at parse time, so
## internal rule storage never carries the token: `$tmp` is the temp
## directory the platform hands out (`getTempDir`: `$TMPDIR` on POSIX,
## `%TEMP%` on Windows), `$usertmp` the user's own temp directory
## (`getUserTempDir`: `/tmp/user/<uid>` on Linux, `%LOCALAPPDATA%\Temp` on
## Windows, `/var/folders/...` on macOS), `$config`/`$data`/`$cache`/`$state`
## the per-OS user directories,
## `$bin` the user executable directory, and `$repo` the nearest `.git`
## ancestor of `projectDir`. A token that does not resolve drops the
## rule.
##
## Display and append contract path targets back to the policy-file form:
## under the project dir as `./name` (`.\name` on Windows), under home as
## `~/...` (`~\...` on Windows), universal root as `/` (`*:\` on Windows);
## everything else stays absolute. Internal rule storage keeps canonical
## absolute paths. On Windows, POSIX/Git-Bash spellings (`/`, `./`, `~/`,
## `/c/...`) are accepted on input and path matching/deduplication is
## case-insensitive.
##
## Rules run top-to-bottom; for paths, the last rule that covers a
## concrete path wins (`covers`: the root itself or, for a one-level
## rule, a direct entry). Anything unmentioned is denied.
##
## Host rules are the seam for the network wall: `resolve` collects
## them and `restrict` enforces them (hostname-allowlist proxy behind a
## kernel loopback fence).
##
## A policy here is a plain `seq[Rule]`; there is no wrapper object.
## File discovery, level cascading, and default rules are the
## consumer's job (3code): concatenate the texts you want and call
## `parsePolicy` once.

import std/[os, strutils, tables]
import ./baseline
import ./paths
export paths.isPathUnder, paths.isWinAllDrivesTarget, paths.msysDrivePath,
       paths.toMsysDrivePath, paths.isFilesystemRoot

type
  AccessKind* = enum
    akDeny, akReadOnly, akWritable, akAsk, akReadAsk

  RuleKind* = enum
    rkPath, rkHost

  Rule* = object
    access*: AccessKind
    hidden*: bool      ## Guard rules: enforced, but not rendered
    selfOnly*: bool    ## Path rule written without a trailing separator:
                       ## covers `path` plus the direct non-directory
                       ## entries in it (`covers`), never the subtree.
                       ## False (the default) is the subtree, which is
                       ## what every rule constructed in code wants and
                       ## what the policy file spells with a trailing
                       ## separator.
    case kind*: RuleKind
    of rkPath:
      path*: string        ## canonical absolute path
    of rkHost:
      host*: string        ## hostname, IPv4/IPv6 literal, or "*" for all
      port*: uint16        ## 0 = all ports

  Resolved* = object
    ## The consumed form of a policy: path roots for the filesystem
    ## backends, plus the parsed host rules for the (future) network half.
    writable*: seq[string]
    readonly*: seq[string]
    denied*: seq[string]
      ## Paths a later rule re-denied after an earlier allow. Under
      ## last-wins these are shadowed in the writable/readonly lists, so
      ## backends that only see those lists would wrongly allow them;
      ## the backends enforce them on top (Seatbelt/Windows subtract
      ## natively, Linux bind-masks them in a mount namespace).
    writableSelf*: seq[string]
    readonlySelf*: seq[string]
    deniedSelf*: seq[string]
      ## The one-level half of the same three lists: rules written
      ## without a trailing separator. They cover the path and the
      ## direct non-directory entries in it, so they cannot ride the
      ## subtree lists (a kernel root there grants everything beneath).
      ## The backends grant the object itself plus each direct file
      ## entry, and `deniedSelf` keeps a later one-level deny from
      ## re-granting what the enumeration would otherwise hand out.
    hosts*: seq[Rule]

# ---------------------------------------------------------------- classification

proc isAbsTarget*(rest: string): bool =
  ## True when the target starts absolute: `/`, `\`, Windows UNC `\\...`,
  ## Windows all-drives root (`*:\`, `*:/`, `*:`), or a Windows drive root
  ## like `C:` or `C:\`.
  if rest.len == 0: return false
  if rest[0] in {'/', '\\'}: return true
  if isWinAllDrivesTarget(rest): return true
  rest.len >= 2 and rest[0] in {'A'..'Z', 'a'..'z'} and rest[1] == ':'

# ---------------------------------------------------------------- hosts

proc isValidHost*(h: string): bool =
  ## Hostname label rules, or an IPv4/IPv6 literal, or the bare `*`.
  if h == "*": return true
  if h.len == 0 or h.len > 253: return false
  if h.contains(':') or h.contains('['):
    # IPv6 literal, with or without brackets. Full validation is left to
    # the network half; here we only need "looks like an address".
    var v = h
    if v.startsWith("[") and v.endsWith("]"): v = v[1 .. ^2]
    return v.len > 0 and v.allCharsInSet({'0'..'9', 'a'..'f', 'A'..'F', ':'})
  if h.allCharsInSet({'0'..'9', '.'}):
    # IPv4: four 0-255 octets.
    let parts = h.split('.')
    if parts.len != 4: return false
    for p in parts:
      if p.len == 0 or p.len > 3: return false
      try:
        if parseInt(p) > 255: return false
      except ValueError:
        return false
    return true
  # Hostname: labels of [a-z0-9-], not starting/ending with '-'. A
  # leading `*.` label arms the suffix-wildcard form and validates the
  # rest as an ordinary hostname.
  var v = h
  if v.startsWith("*."): v = v[2 .. ^1]
  if v.len == 0: return false
  for label in v.split('.'):
    if label.len == 0 or label.len > 63: return false
    if label[0] == '-' or label[^1] == '-': return false
    if not label.allCharsInSet({'a'..'z', 'A'..'Z', '0'..'9', '-'}):
      return false
  true

proc parseHost*(rest: string): tuple[host: string, port: uint16] =
  ## Split a host target into host and port. `host:443`, `[::1]:8080`,
  ## bare `host` / `1.2.3.4` / `::1` (port 0 = all). Raises ValueError on
  ## a bad port.
  var h = rest
  var port = 0'u16
  if h.startsWith("["):
    let close = h.find(']')
    if close > 0:
      let tail = h[close + 1 .. ^1]
      if tail.startsWith(":"):
        let p = parseInt(tail[1 .. ^1])
        if p < 0 or p > 65535:
          raise newException(ValueError, "bad port: " & tail)
        port = p.uint16
      h = h[1 .. close - 1]
  else:
    # host:port has exactly one colon; IPv6 literals have several and are
    # kept whole.
    let c1 = h.find(':')
    if c1 >= 0 and h.find(':', c1 + 1) < 0:
      let p = parseInt(h[c1 + 1 .. ^1])
      if p < 0 or p > 65535:
        raise newException(ValueError, "bad port: " & h)
      port = p.uint16
      h = h[0 .. c1 - 1]
  if not isValidHost(h):
    raise newException(ValueError, "bad host: " & rest)
  (h, port)

proc classifyTarget*(rest: string): RuleKind =
  ## Path or host, per the first-character convention in the module
  ## docs: `./foo` is a path, a bare `foo` is a host. Targets that
  ## fail host validation are dropped by parseHost, never re-read as
  ## paths. A `$var` target is always a path, known token or not, so it
  ## never reaches parseHost.
  let t = rest.strip()
  if t.len == 0: return rkPath
  let c = t[0]
  if c in {'/', '\\', '~', '.', '$'}: rkPath
  elif isAbsTarget(t): rkPath
  else: rkHost

# ---------------------------------------------------------------- dynamic dirs

const DynamicVars* = ["tmp", "usertmp", "config", "data", "cache",
                      "state", "bin", "repo"]
  ## The dynamic directory tokens (`$name`), in documentation order.

func stripTrailSep(p: string): string =
  ## A directory path without its trailing separator, except for a
  ## filesystem root (`/`, `C:\`): `getHomeDir` and friends end in one,
  ## and joining a subpath onto it would otherwise leave a doubled
  ## separator in the rule path.
  result = p
  while result.len > 1 and result[^1] == DirSep:
    when defined(windows):
      if result.len == 3 and result[1] == ':': break
    result.setLen(result.len - 1)

func cleanDir(p: string): string =
  ## A resolved directory in cleaned absolute form: MSYS spellings and
  ## drive letters normalized on Windows, no trailing separator (except
  ## for a filesystem root).
  if p.len == 0: return ""
  when defined(windows):
    result = msysDrivePath(p).normalizedPath
    if result.len >= 2 and result[0] in {'a'..'z'} and result[1] == ':':
      result[0] = result[0].toUpperAscii
  else:
    result = p.normalizedPath
  if result.len > 1: result = stripTrailSep(result)

proc homeBase(): string =
  ## Home dir without its trailing separator (empty when unresolvable).
  let h = getHomeDir()
  if h.len == 0: return ""
  stripTrailSep(h)

proc envDir(name: string): string =
  ## An environment override directory (XDG_*), cleaned, or "" when
  ## unset or empty.
  let v = getEnv(name)
  if v.len == 0: return ""
  stripTrailSep(v)

proc findGitRepoRoot*(startDir: string): string =
  ## The nearest ancestor of `startDir` (itself included) holding a
  ## `.git` entry, as an absolute cleaned path. Both a `.git` directory
  ## (ordinary repository) and a `.git` file (worktree, submodule) count.
  ## Empty when no ancestor has one, or when `startDir` is empty.
  if startDir.len == 0: return ""
  var d = startDir
  when defined(windows):
    d = msysDrivePath(d)
  try:
    d = absolutePath(d).normalizedPath
  except CatchableError:
    return ""
  while d.len > 0:
    let gitPath = d / ".git"
    if dirExists(gitPath) or fileExists(gitPath):
      return d
    let (head, tail) = splitPath(d)
    if tail.len == 0 or head.len == 0 or head == d: break
    d = head
  ""

when not defined(windows):
  import std/posix

proc isOwnedRealDir*(path: string; uid: int): bool =
  ## True when `path` is a directory owned by `uid` with no symlink in
  ## it: every component from the root down must be a real directory, so
  ## a symlinked `/tmp` or `/tmp/user` cannot pass off someone else's
  ## directory as the user's own. Always false on Windows.
  when defined(windows):
    discard
  else:
    var p = path.strip(leading = false, trailing = true, chars = {'/'})
    if p.len == 0 or p[0] != '/': return false
    var leaf = true
    var st: Stat
    while true:
      if lstat(p.cstring, st) != 0: return false
      if not S_ISDIR(st.st_mode): return false
      if leaf:
        if st.st_uid.int != uid: return false
        leaf = false
      if p == "/": break
      let parent = parentDir(p)
      if parent == p: break
      p = parent
    true

proc getUserTempDir*(): string =
  ## The user's own temp directory: the private scratch area the OS gives
  ## each user, falling back to the platform temp dir (`getTempDir`).
  ## Self-contained (std/os and, on POSIX, std/posix only) so it can move
  ## to a shared utility package as is.
  ##
  ## * Windows: `%LOCALAPPDATA%\Temp`;
  ## * macOS: `getTempDir()`, which is already the per-user
  ##   `/var/folders/...`;
  ## * Linux and other POSIX: `$TMPDIR` when set, else `/tmp/user/<uid>`
  ##   when that is a real directory owned by `<uid>` (no symlink in the
  ##   path), else `/tmp` (`getTempDir()`).
  ##
  ## A candidate that is unset, missing, or not a directory falls back to
  ## `getTempDir()`.
  when defined(windows):
    result = envDir("LOCALAPPDATA")
    if result.len > 0: result = result / "Temp"
    if result.len > 0 and not dirExists(result): result = ""
  elif defined(macosx):
    result = ""
  else:
    result = ""
    if envDir("TMPDIR").len == 0:
      let cand = "/tmp/user" / $getuid()
      if isOwnedRealDir(cand, getuid().int): result = cand
  if result.len == 0:
    result = stripTrailSep(getTempDir())

proc resolveDynamicDir*(name, projectDir: string): string =
  ## The absolute cleaned directory a dynamic token names, or "" when
  ## the name is unknown or the token cannot resolve (`$repo` outside a
  ## git repository). XDG environment overrides win where the spec has
  ## one; the platform defaults are spelled out per OS because the
  ## stdlib getters disagree with the desktop convention on macOS and
  ## Windows (`getConfigDir` reports `~/.config` on macOS, `getCacheDir`
  ## is the whole `%LOCALAPPDATA%` on Windows).
  case name
  of "tmp":
    when defined(android):
      # Nim before 2.4 did not honor TMPDIR in getTempDir on Android.
      result = envDir("TMPDIR")
    else:
      result = ""
    if result.len == 0:
      result = stripTrailSep(getTempDir())
  of "usertmp":
    result = getUserTempDir()
  of "config":
    result = envDir("XDG_CONFIG_HOME")
    if result.len == 0:
      when defined(windows):
        result = envDir("APPDATA")
        if result.len == 0: result = homeBase() / "AppData" / "Roaming"
      elif defined(macosx):
        result = homeBase() / "Library" / "Application Support"
      else:
        result = homeBase() / ".config"
  of "data":
    result = envDir("XDG_DATA_HOME")
    if result.len == 0:
      when defined(windows):
        result = envDir("LOCALAPPDATA")
        if result.len == 0: result = homeBase() / "AppData" / "Local"
      elif defined(macosx):
        result = homeBase() / "Library" / "Application Support"
      else:
        result = homeBase() / ".local" / "share"
  of "cache":
    result = envDir("XDG_CACHE_HOME")
    if result.len == 0:
      when defined(windows):
        # Not the whole %LOCALAPPDATA%: browser profiles and credentials
        # live there, and so does 3code itself.
        result = envDir("LOCALAPPDATA")
        if result.len == 0: result = homeBase() / "AppData" / "Local"
        result = result / "Cache"
      elif defined(macosx):
        result = homeBase() / "Library" / "Caches"
      else:
        result = homeBase() / ".cache"
  of "state":
    result = envDir("XDG_STATE_HOME")
    if result.len == 0:
      when defined(windows):
        result = envDir("LOCALAPPDATA")
        if result.len == 0: result = homeBase() / "AppData" / "Local"
      elif defined(macosx):
        result = homeBase() / "Library" / "Application Support"
      else:
        result = homeBase() / ".local" / "state"
  of "bin":
    result = homeBase() / ".local" / "bin"
  of "repo":
    result = findGitRepoRoot(projectDir)
  else:
    result = ""
  result = cleanDir(result)

proc splitDynamicTarget*(target: string): tuple[isDyn: bool, name, tail: string] =
  ## Split a `$var` target into the token name and the subpath after it:
  ## `$cache` -> (true, "cache", ""), `$cache/pip` -> (true, "cache", "pip").
  ## The character after the name must be end-of-string or a separator,
  ## so `$tmpdir` names the token `tmpdir` (unknown), never `tmp` plus
  ## `dir`. A target without a leading `$` is not dynamic.
  if target.len == 0 or target[0] != '$':
    return (false, "", "")
  let idx = target.find({'/', '\\'})
  if idx < 0:
    (true, target[1 .. ^1], "")
  else:
    (true, target[1 ..< idx], target[idx + 1 .. ^1])

proc expandDynamicPath*(target, projectDir: string): tuple[ok: bool, path: string] =
  ## Resolve a `$var` target (bare or with a subpath) to an absolute path.
  ## A target that is not dynamic passes through unchanged (`ok`). `ok`
  ## is false when the token is unknown or unresolvable (`$repo` outside
  ## a git repository): the caller must drop the rule rather than fall
  ## back to `projectDir` or `/`.
  let (isDyn, name, tail) = splitDynamicTarget(target)
  if not isDyn: return (true, target)
  let base = resolveDynamicDir(name, projectDir)
  if base.len == 0: return (false, "")
  if tail.len == 0: return (true, base)
  (true, base / tail)

# ---------------------------------------------------------------- paths

func formatWindowsPolicyPath*(resolved, projectDir, homeDir: string;
                              selfOnly = true): string =
  ## Format a cleaned absolute Windows path in canonical Windows policy
  ## form: `*:\` for the universal root (`/` or `\`), `.` / `.\sub`
  ## (or `.\` for the subtree form) under `projectDir`, `~` / `~\sub`
  ## under `homeDir`, else native `C:\...` (uppercase drive letter) or
  ## UNC `\\server\share\...`. `selfOnly` drops the trailing separator
  ## (the one-level form). Prefix checks are case-insensitive so
  ## `/c/users/me/foo` still contracts to `~\foo`.
  var p = msysDrivePath(resolved).replace('/', '\\')
  if p.len == 0:
    return ""
  if p == "\\" or isWinAllDrivesTarget(p):
    return "*:\\"
  if p.len >= 2 and p[0] in {'a'..'z'} and p[1] == ':':
    p[0] = p[0].toUpperAscii
  let pLow = p.toLowerAscii
  let tail = if selfOnly: "" else: "\\"
  var proj = msysDrivePath(projectDir).replace('/', '\\')
  while proj.len > 3 and proj[^1] == '\\':
    proj.setLen(proj.len - 1)
  if proj.len > 0:
    let projLow = proj.toLowerAscii
    if pLow == projLow:
      return "." & tail
    let projPrefix = if projLow.endsWith('\\'): projLow else: projLow & "\\"
    if pLow.len > projPrefix.len and pLow.startsWith(projPrefix):
      return ".\\" & p[projPrefix.len .. ^1] & tail
  var home = msysDrivePath(homeDir).replace('/', '\\')
  while home.len > 3 and home[^1] == '\\':
    home.setLen(home.len - 1)
  if home.len > 1:
    let homeLow = home.toLowerAscii
    if pLow == homeLow:
      return "~" & tail
    let homePrefix = if homeLow.endsWith('\\'): homeLow else: homeLow & "\\"
    if pLow.len > homePrefix.len and pLow.startsWith(homePrefix):
      return "~\\" & p[homePrefix.len .. ^1] & tail
  p & tail

func pathRuleKey*(p: string): string =
  ## Canonical lookup key for comparing and deduplicating path rules.
  ## On Windows, paths are case-insensitive, separator-tolerant, MSYS
  ## drive spellings map to their native drive, and `*:\` / `/` / `\`
  ## all identify the same universal root.
  when defined(windows):
    if isWinAllDrivesTarget(p) or p == "/" or p == "\\":
      "\\"
    else:
      var s = msysDrivePath(p).replace('/', '\\')
      while s.len > 3 and s[^1] == '\\':
        s.setLen(s.len - 1)
      s.toLowerAscii
  else:
    p

func isImmediateChild*(path, root: string): bool =
  ## True when `path` sits exactly one level inside `root` (both cleaned
  ## absolute, separator-tolerant on Windows). `root` itself is not a
  ## child of itself, and a grandchild is not immediate.
  if root.len == 0 or path.len <= root.len: return false
  when defined(windows):
    var p = msysDrivePath(path).replace('/', '\\')
    var r = msysDrivePath(root).replace('/', '\\')
    while p.len > 3 and p[^1] == '\\': p.setLen(p.len - 1)
    while r.len > 3 and r[^1] == '\\': r.setLen(r.len - 1)
    if p.len <= r.len: return false
    if not p.toLowerAscii.startsWith(r.toLowerAscii): return false
    var i = r.len
    if r[^1] != '\\':
      if p[i] != '\\': return false
      inc i
    i < p.len and p.find('\\', i) < 0
  else:
    if not path.startsWith(root): return false
    var i = root.len
    if root[^1] != DirSep:
      if path[i] != DirSep: return false
      inc i
    i < path.len and path.find(DirSep, i) < 0

proc selfEntries*(dir: string; skip: openArray[string] = []): seq[string] =
  ## The entries `dir` covers one level deep: the path itself, plus every
  ## direct entry that is not a directory (`a/` owns the names in `a`,
  ## not the directories in it - their contents are the next level).
  ## Paths in `skip` (deny-narrowed ones) are left out, so a one-level
  ## grant never re-grants what a later rule closed. Used by the OS
  ## backends, which cannot express "this directory, one level" any
  ## other way: a kernel root on a directory is always the whole
  ## subtree. A `dir` that is not an existing directory yields just
  ## itself (a file rule is already exact).
  result = @[dir]
  if not dirExists(dir): return
  try:
    for kind, path in walkDir(dir, relative = false):
      if kind in {pcDir, pcLinkToDir}: continue
      var covered = false
      for s in skip:
        if s.len > 0 and isPathUnder(path, s): covered = true; break
      if not covered: result.add path
  except CatchableError:
    discard

proc canonicalForDisplay(p: string): string =
  ## Symlink-resolved form for display contraction only. macOS returns
  ## /var/... from $TMPDIR but /private/var/... from getcwd; comparing
  ## one against the other without resolving makes every temp-dir path
  ## miss the project prefix and render absolute. Resolution is
  ## prefix-wise: realpath fails on paths that do not exist yet, so
  ## resolve the longest existing ancestor and re-append the tail.
  ## The walk stops at a bare drive prefix or `\` on Windows: `C:` is
  ## not an ancestor but the process's current directory ON that drive,
  ## and single-leading-`\` POSIX-shaped paths like `\etc\hosts` must
  ## not be rewritten onto the current drive.
  when defined(windows):
    if p.len > 0 and p[0] == '\\' and not p.startsWith("\\\\"):
      return p
  var dir = p
  var tail = ""
  while dir.len > 0:
    when defined(windows):
      if dir == "\\" or (dir.len in 2..3 and dir[1] == ':'): break
    try:
      let r = expandFilename(dir)
      if r.len > 0:
        return if tail.len > 0: r & tail else: r
    except CatchableError:
      discard
    let (head, last) = splitPath(dir)
    if last.len == 0: break
    tail = DirSep & last & tail
    dir = head.normalizedPath
  p

proc contractPath*(path, projectDir: string; selfOnly = true): string =
  ## The policy-file form of an absolute cleaned path: under
  ## `projectDir` as `./name` (`.` / `./` for the project dir itself;
  ## `.\name` and `.` / `.\` on Windows), under home as `~/...` (`~\...`
  ## on Windows), universal root as `/` (`*:\` on Windows), else
  ## absolute. `selfOnly` (the default) emits the rule without a
  ## trailing separator, the one-level form that names the path itself;
  ## pass false for the subtree form, which carries the separator. The
  ## universal root is always written with its separator - "every
  ## directory" has no one-level spelling. Display and append only;
  ## internal rule storage stays absolute.
  when defined(windows):
    if path.len == 0: return ""
    let p =
      if path == "\\" or path == "/" or isWinAllDrivesTarget(path):
        "\\"
      else:
        canonicalForDisplay(msysDrivePath(path).normalizedPath)
    let proj = canonicalForDisplay(msysDrivePath(projectDir).normalizedPath)
    let home = canonicalForDisplay(getHomeDir().normalizedPath)
    formatWindowsPolicyPath(p, proj, home, selfOnly)
  else:
    let proj = projectDir.normalizedPath
    let pathC = canonicalForDisplay(path)
    let projC = canonicalForDisplay(proj)
    # The policy file is portable text: the separator in the emitted
    # form is always '/', on POSIX (normalizePolicyPath accepts both
    # when parsing back).
    let tail = if selfOnly: "" else: "/"
    if path.len > 0 and isFilesystemRoot(pathC): return "/"
    if pathC == projC: return "." & tail
    if pathC.len > projC.len and pathC.startsWith(projC & DirSep):
      return "./" & (pathC[projC.len + 1 .. ^1]).replace(DirSep, '/') & tail
    let home = getHomeDir().normalizedPath
    if home.len > 1 or (home.len == 1 and home != $DirSep):
      if path == home: return "~" & tail
      if path.len > home.len and
          path.startsWith(home & DirSep):
        return "~/" & (path[home.len + 1 .. ^1]).replace(DirSep, '/') & tail
    path.replace(DirSep, '/') & tail

proc normalizePolicyPath*(p: string; projectDir: string): string =
  ## Resolve a policy path target to an absolute, cleaned form. An empty
  ## target (the bare access code) becomes `projectDir` itself. Tilde is
  ## expanded, and a `$var` target is resolved per OS
  ## (`expandDynamicPath`) with the empty string as the answer when it
  ## does not resolve. No symlink resolution: the policy file is
  ## hand-written and the literal cleaned form is what the user expects
  ## to match.
  ##
  ## On Windows, `*:\` / `*:/` / `*:` / `/` / `\` normalize to the
  ## universal root `\`, MSYS `/c/...` and `\c\...` map to `C:\...`,
  ## UNC `\\server\share` and `//server/share` normalize to
  ## `\\server\share`, and drive letters uppercase.
  var q = p.strip
  if q.len > 0 and q[0] == '$':
    let (ok, expanded) = expandDynamicPath(q, projectDir)
    if not ok: return ""
    q = expanded
  when defined(windows):
    if q.len == 0:
      result = msysDrivePath(projectDir).normalizedPath
      if result.len >= 2 and result[0] in {'a'..'z'} and result[1] == ':':
        result[0] = result[0].toUpperAscii
      return
    if isWinAllDrivesTarget(q) or q == "/" or q == "\\":
      return "\\"
    if q.startsWith("~"): q = expandTilde(q)
    q = msysDrivePath(q)
    try:
      result = if isAbsolute(q): q.normalizedPath
               else: (msysDrivePath(projectDir) / q).normalizedPath
    except CatchableError:
      result = q
    if result.len >= 2 and result[0] in {'a'..'z'} and result[1] == ':':
      result[0] = result[0].toUpperAscii
  else:
    if q.len == 0: return projectDir
    if q.startsWith("~"): q = expandTilde(q)
    try:
      if isAbsolute(q): q.normalizedPath else: (projectDir / q).normalizedPath
    except CatchableError:
      q

# ---------------------------------------------------------------- parsing

proc splitTargetDepth*(rest: string): tuple[target: string, selfOnly: bool] =
  ## Split a policy target into its text and its depth, which the
  ## trailing separator decides: `./`, `~/`, `/home/` cover the subtree,
  ## `.`, `~`, `/home` cover the path and the entries directly inside
  ## it, and `/` (the universal root, which has no one-level form)
  ## covers everything. The bare access word is the project dir, one
  ## level (`selfOnly`), matching what an empty target normalized to.
  ## A trailing separator on a host target is meaningless and simply
  ## stripped; a Windows drive root keeps its own (`C:\` is a root, not
  ## the relative `C:`).
  var t = rest.strip()
  result.selfOnly = true
  result.target = t
  if t.len == 0 or t[^1] notin {'/', '\\'}:
    return
  result.selfOnly = false
  while t.len > 1 and t[^1] in {'/', '\\'}:
    if t.len == 3 and t[1] == ':' and t[0] in {'A'..'Z', 'a'..'z'}:
      break
    t.setLen(t.len - 1)
  result.target = t

proc pathTargetDepth*(target, projectDir: string):
    tuple[path: string, selfOnly: bool] =
  ## The canonical absolute path a policy target names, plus its depth.
  ## A filesystem root (`/`, `*:\`, `C:\`) has no one-level form - it
  ## means "every directory" - so it is always the subtree form, however
  ## it was spelled.
  let (tgt, selfOnly) = splitTargetDepth(target)
  let p = normalizePolicyPath(tgt, projectDir)
  (p, selfOnly and not isFilesystemRoot(p))

proc parsePolicy*(text: string; projectDir: string): seq[Rule] =
  ## Parse policy DSL text into ordered rules. Blank lines and `#`
  ## comments are skipped. Unrecognised verbs, bad hosts, and bad ports
  ## are skipped silently so a half-edited file still loads its valid
  ## lines (the user owns this file and can see what they wrote).
  ## A `$var` target that does not resolve drops its line too.
  for raw in text.splitLines:
    let line = raw.strip(leading = true, trailing = false)
    if line.len == 0 or line[0] == '#': continue
    # The access word must stand alone (end of line or whitespace
    # after it); a line starting with anything else is treated as a
    # host rule and dropped below when the host is invalid.
    var access = akWritable
    var rest = ""
    let first = line.split(Whitespace, 1)[0]
    case first
    of "allow": access = akWritable
    of "deny": access = akDeny
    of "readonly": access = akReadOnly
    of "ask": access = akAsk
    of "readask": access = akReadAsk
    else: rest = line
    if rest.len == 0:
      rest = line[first.len .. ^1].strip()
    let (target, _) = splitTargetDepth(rest)
    if classifyTarget(target) == rkPath:
      let (path, oneLevel) = pathTargetDepth(rest, projectDir)
      # An empty path is an unresolved `$var` (unknown token, or `$repo`
      # outside a git repository). Drop the rule: an empty path would
      # otherwise read as the filesystem root.
      if path.len == 0: continue
      result.add Rule(access: access, kind: rkPath, selfOnly: oneLevel,
                      path: path)
    else:
      try:
        let (host, port) = parseHost(target)
        result.add Rule(access: access, kind: rkHost,
                        host: host, port: port)
      except ValueError:
        continue

proc loadPolicy*(path: string; projectDir: string): seq[Rule] =
  ## Read and parse the policy file at `path`, resolving relative targets
  ## against `projectDir`. A missing file yields no rules.
  if not fileExists(path): return @[]
  parsePolicy(readFile(path), projectDir)

# ---------------------------------------------------------------- queries

proc covers*(r: Rule; path: string): bool =
  ## Whether path rule `r` decides `path`: a subtree rule covers its
  ## root and everything under it, a one-level rule covers the path it
  ## names plus the entries directly inside it that are not directories.
  ## That is what makes `ask /` + `deny ~` deny the home dir while the
  ## directories in it stay merely unmentioned, and `ask /` + `allow ~`
  ## reach the files sitting in the home dir without opening the
  ## directories there. A candidate that does not exist yet counts as a
  ## file: `allow ~` covers a `~/notes.txt` about to be created. Host
  ## rules never cover paths.
  if r.kind != rkPath: return false
  if not isPathUnder(path, r.path): return false
  if not r.selfOnly: return true
  if pathRuleKey(path) == pathRuleKey(r.path): return true
  isImmediateChild(path, r.path) and not dirExists(path)

proc checkPath*(rules: openArray[Rule]; path: string): AccessKind =
  ## Effective access for a concrete absolute `path`: the last path rule
  ## that covers it wins. Deny when nothing covers the path, which is
  ## the safe default. Host rules never affect paths.
  result = akDeny
  for r in rules:
    if covers(r, path):
      result = r.access

proc resolve*(rules: openArray[Rule]; includeBaseline: bool = true): Resolved =
  ## Walk the ordered rules into the consumed form. Last-wins per
  ## canonical path: a later rule for a path supersedes every earlier one
  ## for that same path (case-insensitively on Windows). Deny is the
  ## default for anything unmentioned, so deny rules only matter as
  ## overrides of earlier allows; they drop the path from both lists.
  ## When `includeBaseline` is false, denies are only kept when they
  ## narrow a rule explicitly present in `rules` (not `baselineRead`).
  ## Host rules pass through with their access intact (last-wins per
  ## host:port key only collapses repeats of the exact same key); the
  ## wall matcher applies ordering across keys.
  var latest: Table[string, AccessKind]
  var lastIndex: Table[string, int]
  var pathForKey: Table[string, string]
  var selfOnlyForKey: Table[string, bool]
  var order: seq[string]
  for i, r in rules:
    case r.kind
    of rkPath:
      # The depth is part of a rule's identity: `deny ~` and `deny ~/`
      # are different rules, and the later one does not replace the
      # earlier one for the paths only it covers.
      let key = "\x01" & pathRuleKey(r.path) & (if r.selfOnly: "\x02" else: "")
      if key notin latest: order.add key
      pathForKey[key] = r.path
      selfOnlyForKey[key] = r.selfOnly
      latest[key] = r.access
      lastIndex[key] = i
    of rkHost:
      let key = "\x00" & r.host & ":" & $r.port
      if key notin latest: order.add key
      latest[key] = r.access
      lastIndex[key] = i
  for k in order:
    if k.startsWith("\x00"):
      let key = k[1 .. ^1]
      # Denies are carried too: last-wins happens per host:port KEY, so
      # `+host:80` then `-host:443` must keep BOTH rules (the matcher
      # sees them in policy order). The wall's HostList does the real
      # last-wins at match time. akReadOnly, akAsk and akReadAsk are
      # meaningless for hosts (the wall has no user to ask) and dropped.
      if latest[k] in {akDeny, akWritable}:
        let c = key.rfind(':')
        result.hosts.add Rule(access: latest[k], kind: rkHost,
                              host: key[0 .. c - 1],
                              port: uint16(parseUInt(key[c + 1 .. ^1])))
    else:
      let p = pathForKey[k]
      # "One level" only means anything for a directory: a file has no
      # entries, so its one-level form is the plain path rule and rides
      # the subtree lists, where every backend already handles files
      # exactly and where a deny still cancels a baseline grant.
      let selfOnly = selfOnlyForKey[k] and dirExists(p)
      case latest[k]
      of akWritable:
        if selfOnly: result.writableSelf.add p
        else: result.writable.add p
      of akReadOnly, akReadAsk:
        # `readask` is a readonly fence to the backends: the read grant
        # is what the user approved, and the write denial is what raises
        # the next ask.
        if selfOnly: result.readonlySelf.add p
        else: result.readonly.add p
      of akDeny, akAsk:
        # A deny (and an ask, which denies until the consumer's user
        # approves and rewrites the policy) needs compensating
        # enforcement when it narrows an
        # allow that survives in the output lists, or a baseline root
        # the backends auto-grant (Landlock unions rules, so an
        # explicit deny under a baseline root must be carried through).
        # A LATER broader allow/readonly supersedes it first: checkPath
        # answers by the last rule COVERING the path, so a deny that a
        # later allow re-covers must not stay masked, or the kernel
        # backend would deny what the in-process gate allows.
        var superseded = false
        for j in lastIndex[k] + 1 ..< rules.len:
          let rr = rules[j]
          if rr.access in {akWritable, akReadOnly, akReadAsk} and covers(rr, p):
            superseded = true
            break
        if superseded: continue
        # One-level roots grant their entries one by one in the
        # backends, so a deny on the root or on a direct entry of it
        # must ride along as a one-level deny - as a subtree deny it
        # would mask everything beneath, which the policy left open.
        var narrowed = false
        for w in result.writable:
          if isPathUnder(p, w): narrowed = true; break
        if not narrowed:
          for ro in result.readonly:
            if isPathUnder(p, ro): narrowed = true; break
        if not narrowed and includeBaseline:
          for b in baselineRead:
            if isPathUnder(p, b): narrowed = true; break
        if not narrowed:
          for w in result.writableSelf:
            if isPathUnder(p, w) or isImmediateChild(p, w):
              narrowed = true; break
          if not narrowed:
            for ro in result.readonlySelf:
              if isPathUnder(p, ro) or isImmediateChild(p, ro):
                narrowed = true; break
        if not narrowed: continue
        if selfOnly: result.deniedSelf.add p
        else: result.denied.add p

proc renderPolicy*(rules: openArray[Rule];
                   projectDir = ""): string =
  ## Human-readable dump of the effective rules, newest last (matching
  ## file order). Hidden rules (implicit guards) are enforced but not
  ## shown. With a non-empty `projectDir`, path targets contract to the
  ## policy-file form (`./foo` / `.\foo` under the project dir, `./` / `.\`
  ## for the project dir itself, `~/...` / `~\...` under home, `/` / `*:\`
  ## for the universal root); with empty, paths print absolute.
  var shown = 0
  for r in rules:
    if not r.hidden: inc shown
  if shown == 0:
    return "(no sandbox rules)"
  for r in rules:
    if r.hidden: continue
    let label =
      case r.access
      of akDeny: "deny    "
      of akReadOnly: "readonly"
      of akReadAsk: "readask "
      of akWritable: "allow   "
      of akAsk: "ask     "
    case r.kind
    of rkPath:
      let p =
        if projectDir.len > 0: contractPath(r.path, projectDir, r.selfOnly)
        else:
          when defined(windows):
            if r.path == "\\" or r.path == "/" or isWinAllDrivesTarget(r.path):
              "*:\\"
            else:
              r.path
          else:
            r.path
      result.add label & "  " & p & "\n"
    of rkHost:
      let suffix = if r.port == 0: "" else: ":" & $r.port
      result.add label & "  " & r.host & suffix & "\n"

proc replaceAccess*(text, target, verb: string;
                    projectDir = ""): string =
  ## Strip existing rules for `target` that carry a real access verb and
  ## append `verb target` at the end. A rule only matches when the verb
  ## stands alone at a word boundary, so a hostname like
  ## `deny.corp.internal` is never mistaken for a deny rule. Host rules
  ## compare on the (host, port) pair, and a malformed host line is
  ## never stripped. Path rules compare on their resolved absolute
  ## form (case-insensitively on Windows) when `projectDir` is given, so
  ## `./foo` and `/proj/dir/foo` (or `C:\Foo` and `/c/foo`) match the
  ## same rule; without `projectDir` they compare literal, an exact
  ## string match or a bare verb (the project dir) when `target` is
  ## empty. Lines that fail to parse keep their place, untouched.
  let cmpPaths = projectDir.len > 0
  # The depth is part of a rule's identity: `allow ./x` (one level) and
  # `allow ./x/` (subtree) are different rules, so flipping one never
  # strips the other.
  proc keyOf(t: string): tuple[kind: char, key: string] =
    let (tgt, _) = splitTargetDepth(t)
    let depth = if splitTargetDepth(t).selfOnly: "" else: "\x02"
    if classifyTarget(tgt) == rkPath:
      if cmpPaths:
        let norm = normalizePolicyPath(tgt, projectDir)
        if norm.len == 0:
          # An unresolvable `$var` (unknown token, or `$repo` outside a
          # git repository): key on the raw spelling, so two unresolved
          # lines never collapse onto one empty key and strip each other.
          ('\x01', "\x03" & tgt & depth)
        else:
          let oneLevel = pathTargetDepth(t, projectDir).selfOnly
          let mark = if oneLevel: "" else: "\x02"
          ('\x01', pathRuleKey(norm) & mark)
      else:
        ('\x01', tgt & depth)
    else:
      try:
        let (h, p) = parseHost(tgt)
        ('\x00', h & ":" & $p)
      except ValueError:
        ('\x00', "\x01" & tgt)  # unparseable: can never match a rule
  let targetKey = keyOf(target)
  var lines = text.splitLines
  # splitLines yields a phantom empty tail for newline-terminated text;
  # drop it or it would round-trip into a growing stack of blank lines.
  if lines.len > 0 and lines[^1].len == 0: lines.setLen(lines.len - 1)
  for raw in lines:
    let line = raw.strip(leading = true, trailing = false)
    if line.len == 0 or line[0] == '#':
      result.add raw & "\n"
      continue
    let first = line.split(Whitespace, 1)[0]
    var rest = ""
    if first in ["allow", "deny", "readonly", "ask", "readask"]:
      rest = line[first.len .. ^1].strip()
      let ruleKey = keyOf(rest)
      if ruleKey == targetKey:
        continue  # superseded: the new rule at the end replaces it
    result.add raw & "\n"
  result.add verb & (if target.len > 0: " " & target else: "") & "\n"

proc appendRule*(policyFile, target: string; access: AccessKind;
                 projectDir = ""): bool =
  ## Add a rule to `policyFile`. With a non-empty `projectDir` (the
  ## normal case), a path `target` is normalized to the portable file
  ## form first: `/proj/dir/foo` writes as `./foo`, the project dir
  ## itself as `.` (`./` for the subtree form), home paths as `~/...`.
  ## The depth the caller wrote is kept: a target with a trailing
  ## separator writes the subtree form, without one the one-level form,
  ## so an approved ask writes `allow ~/dir` (the directory, not its
  ## subdirectories) or the file itself. Earlier rules for
  ## the same target are stripped, so flipping allow -> deny (or back)
  ## moves the rule to the end instead of stacking duplicates; other
  ## targets keep their order. Host targets pass through unchanged.
  ## A `$var` target keeps its token spelling. Returns false on write failure.
  let word =
    case access
    of akDeny: "deny"
    of akReadOnly: "readonly"
    of akReadAsk: "readask"
    of akWritable: "allow"
    of akAsk: "ask"
  var t = target
  if t.strip.startsWith("$"):
    # A `$var` target keeps the token spelling the user wrote: the file
    # stays portable instead of pinning today's resolved directory.
    # Deduplication still compares the resolved paths (`keyOf`).
    t = t.strip()
  elif projectDir.len > 0 and classifyTarget(t) == rkPath and t.len > 0:
    let (path, oneLevel) = pathTargetDepth(t, projectDir)
    t = contractPath(path, projectDir, oneLevel)
  try:
    let text = if fileExists(policyFile): readFile(policyFile) else: ""
    writeFile(policyFile, replaceAccess(text, t, word, projectDir))
  except CatchableError:
    return false
  true

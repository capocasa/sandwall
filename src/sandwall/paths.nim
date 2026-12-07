## Shared path helpers used by every OS backend.
##
## Canonicalisation matters because both Landlock and Seatbelt match on
## literal path strings: a rule for `/tmp/foo` won't cover `/tmp/./foo` or
## `/private/tmp/foo` (the macOS symlink target). `normalize` resolves those
## so the backend sees one canonical form.

import std/[os, strutils]

func isWinAllDrivesTarget*(s: string): bool =
  ## True for the Windows all-drives root spelling (`*:\`, `*:/`, `*:`),
  ## which covers every drive letter and UNC share identically to `/`.
  s == "*:\\" or s == "*:/" or s == "*:"

func msysDrivePath*(p: string): string =
  ## Rewrite the MSYS2/Git-Bash drive spelling to the native Windows one:
  ## `/c/dir/file` -> `C:\dir\file`, `/c` or `/c/` -> `C:\`.
  ## Anything that is not `<sep><letter>` or `<sep><letter><sep>...` is
  ## returned unchanged (`/`, `/dev/null`, `\Users\me`, `\\server\share`).
  if p.len < 2 or p[0] notin {'/', '\\'} or
      p[1] notin {'a'..'z', 'A'..'Z'}:
    return p
  if p.len > 2 and p[2] notin {'/', '\\'}:
    return p
  result = p[1].toUpperAscii & ":\\"
  if p.len > 3:
    result.add p[3 .. ^1].replace('/', '\\')

func toMsysDrivePath*(p: string): string =
  ## Native Windows drive path (`C:\dir\file` or `C:/dir/file`) in
  ## MSYS2/Git-Bash spelling (`/c/dir/file`), or `""` when `p` is not a
  ## drive-letter path.
  if p.len < 2 or p[0] notin {'a'..'z', 'A'..'Z'} or p[1] != ':':
    return ""
  result = "/" & p[0].toLowerAscii
  if p.len > 2:
    result.add p[2 .. ^1].replace('\\', '/')
  else:
    result.add "/"

func isFilesystemRoot*(p: string): bool =
  ## True for `/` (POSIX) or a Windows all-drives / drive / UNC root
  ## (`\`, `/`, `*:\`, `C:\`, `\\host\share`).
  if p.len == 0: return true
  when defined(windows):
    if p == "\\" or p == "/" or isWinAllDrivesTarget(p): return true
    let n = p.replace('/', '\\')
    if n.len in 2..3 and n[0] in {'a'..'z', 'A'..'Z'} and n[1] == ':' and
        (n.len == 2 or n[2] == '\\'):
      return true
    if n.startsWith("\\\\"):
      let rest = n[2..^1].strip(leading = false, trailing = true, chars = {'\\'})
      if rest.count('\\') <= 1: return true
    false
  else:
    p == "/"

when defined(windows):
  func upperDriveLetter(p: string): string =
    ## Uppercase a leading Windows drive letter (`c:\...` -> `C:\...`).
    result = p
    if result.len >= 2 and result[0] in {'a'..'z'} and result[1] == ':':
      result[0] = result[0].toUpperAscii

proc normalize*(p: string): string =
  ## Absolute, symlink-resolved path. Falls back to the cleaned absolute
  ## path if the target does not exist yet (e.g. a path we intend to create).
  ## Symlinks must always be resolved, not just for existing paths: macOS
  ## /tmp and /var are symlinks into /private, and Seatbelt matches the
  ## canonical path only - a profile rule naming the symlink never fires.
  ##
  ## On Windows, `*:\` / `/` / `\` stay as the universal root `\`, MSYS
  ## `/c/...` maps to `C:\...`, and drive letters are uppercased.
  when defined(windows):
    if p.len == 0: return ""
    if isWinAllDrivesTarget(p) or p == "/" or p == "\\":
      return "\\"
    let q = msysDrivePath(p)
    result = upperDriveLetter(absolutePath(q).normalizedPath())
    # A single leading `\` (not UNC `\\`) is POSIX-shaped / drive-relative:
    # skip expandFilename so Windows does not resolve it onto the cwd drive.
    if not (result.len > 0 and result[0] == '\\' and not result.startsWith("\\\\")):
      try:
        let r = expandFilename(result)
        if r.len > 0: result = upperDriveLetter(r)
      except CatchableError:
        discard
  else:
    result = absolutePath(p).normalizedPath()
    try:
      let r = expandFilename(result)
      if r.len > 0: result = r
    except CatchableError:
      discard

proc isPathUnder*(path, root: string): bool =
  ## True when `path` equals or is nested under `root` (both cleaned
  ## absolute). Trailing separators are normalised so `/a/b` covers
  ## `/a/b/sub`. An empty `root` matches nothing. Lives here (not in
  ## rules) so the OS backends can use it without the rules cycle.
  ##
  ## On Windows, the universal root (`*:\`, `/`, or `\`) covers every
  ## absolute path (drive-letter `C:\...`, UNC `\\...`, and POSIX-form
  ## `/...`), MSYS `/c/...` spellings match their native drives, and
  ## matching is case-insensitive and separator-tolerant.
  if root.len == 0: return false
  when defined(windows):
    let p =
      if isWinAllDrivesTarget(path): "\\"
      else: msysDrivePath(path).replace('/', '\\')
    let r =
      if isWinAllDrivesTarget(root): "\\"
      else: msysDrivePath(root).replace('/', '\\')
    if r == "\\":
      return p.len > 0 and (p[0] == '\\' or (p.len >= 2 and p[1] == ':'))
    var pl = p.toLowerAscii
    var rl = r.toLowerAscii
    while pl.len > 3 and pl[^1] == '\\': pl.setLen(pl.len - 1)
    while rl.len > 3 and rl[^1] == '\\': rl.setLen(rl.len - 1)
    if pl == rl: return true
    pl.len > rl.len and pl.startsWith(rl) and
      (rl.endsWith('\\') or pl[rl.len] == '\\')
  else:
    if path == root: return true
    path.len > root.len and path.startsWith(root) and
      (root.endsWith(DirSep) or path[root.len] == DirSep)

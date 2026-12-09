## Run a command line inside a Job Object that does not allow breakaway.
##
## A launcher (PowerShell `Start-Process`, some CI runners) can put
## sandwall in such a job. CreateProcessWithLogonW then refuses
## CREATE_BREAKAWAY_FROM_JOB with ERROR_ACCESS_DENIED before any child
## exists, so the spawn has to fall back to the plain flags; this
## wrapper reproduces that parent state on the beck VM (tests/wincli.sh).
##
## Usage: jobwrap [nojob] CMD [ARGS ...]
##
## `nojob` runs the same command line without the job, as the control.

import std/[os, osproc, strutils]
import std/winlean

proc createJobObjectW(attr: pointer; name: WideCString): Handle {.stdcall,
    dynlib: "kernel32", importc: "CreateJobObjectW".}
proc assignProcessToJobObject(job, process: Handle): WINBOOL {.stdcall,
    dynlib: "kernel32", importc: "AssignProcessToJobObject".}
proc getCurrentProcess(): Handle {.stdcall, dynlib: "kernel32",
    importc: "GetCurrentProcess".}

when isMainModule:
  var args = commandLineParams()
  var useJob = true
  if args.len > 0 and args[0] == "nojob":
    useJob = false
    args = args[1 .. ^1]
  if useJob:
    # No limits set means no JOB_OBJECT_LIMIT_BREAKAWAY_OK, which is
    # the state that makes the breakaway flag fail.
    let job = createJobObjectW(nil, nil)
    if job == 0:
      quit("jobwrap: CreateJobObjectW failed: " & $getLastError(), 2)
    if assignProcessToJobObject(job, getCurrentProcess()) == 0:
      quit("jobwrap: AssignProcessToJobObject failed: " & $getLastError(), 2)
  let (output, code) = execCmdEx(args.join(" "))
  stdout.write(output)
  quit(code)

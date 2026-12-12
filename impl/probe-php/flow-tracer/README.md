# tia_flow

Runtime flow probe used by TIA to see where a request's tag travels: every
internal call whose argument carries the tag, every matching return and every
matching echo, each with the full call stack.  It is independent from
`opcode_tracer` (its own header, base directory, config and file names).

## Build

```bash
phpize
./configure
make
```

Copy `modules/tia_flow.so` to the PHP extension directory and enable it with
`extension=tia_flow.so`.

## Arm a request

A request is armed by a header and a per-request directory under the probe
base (override with `TIA_FLOW_BASE`, default `/tmp/tia-flows`):

```
<base>/<id>/config.txt
    tag=<the tag of this request>
    verbose=0|1
    max_value=400
```

`id` is 12 lowercase letters/digits and must match `X-TIA-Flow: <id>`.  The
extension creates the directory if needed and writes
`flow-<pid>-<sec>_<usec>.log` for that request only.

`verbose=1` also logs every call and every echo, regardless of the tag; it is a
debugging mode and produces megabytes on a WordPress request.

## Format

```
hit=call func=query arg=1 value="SELECT ... zq7wz" stack=query@? > ... > {main}@/app/x.php:33
hit=return func=no_check value="zq7wz" stack=no_check@/app/f.php:22 > ... > {main}@/app/x.php:143
hit=echo value="Welcome zq7wz" stack={main}@/app/x.php:144
hit=call func=echo arg=1 value="..." stack=...
#summary opcodes=3251 calls=352 echoes=174 hits=3
```

The stack is the full call chain (`func@file:line`, up to 48 frames).  Values
are escaped: `\"` and `\\` for quote/backslash, control bytes replaced by
`.`, arrays rendered as `array(N)`.

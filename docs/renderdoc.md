# RenderDoc captures over MCP (`rd_mcp.py`)

A second MCP server, apart from Ghidra: RenderDoc captures (`.rdc`) for an agent. The action tree with debug markers, the pipeline
state at an event, buffers read by named struct layouts from a C++ header, textures saved to PNG, and two draws (of two captures,
e.g. an old and a new build) compared field by field. Made for D3D12 (bindless heaps, mesh shaders); the common pipeline state
RenderDoc gives works for its other APIs too, untested.

## Requirements

RenderDoc installed (tested 1.47, `C:\Program Files\RenderDoc`; elsewhere set `RENDERDOC_DIR`). RenderDoc ships no `renderdoc.pyd`
for an outside Python: its module lives in the embedded Python 3.8 of `qrenderdoc.exe`. So every open capture is a process
`qrenderdoc.exe --python rd_worker.py` that runs the script before its UI would open (it never opens), connects back to the server
on 127.0.0.1 with a token and serves one JSON line per request. The server itself runs in `.venv` (standard library only).

Closing a capture, the server's end, or a channel failure (timeout `RD_TIMEOUT`, 600 s; a crash) ends its process; a capture whose
process died is dropped and can be opened again under its name. An error inside a request (a bad event, resource, layout) leaves
the capture open. Workers run in a Windows job that ends them when the server ends in any way, a hard kill too.

## Registration

```
claude mcp add -s user -e RD_LAYOUTS=<path>/shader_layouts.hpp renderdoc -- <RETools>/.venv/Scripts/python.exe -X utf8 <RETools>/rd_mcp.py
```

(`-s user`: every project; `-s project` writes the project's `.mcp.json`.) Or in `.mcp.json`:

```json
{"mcpServers": {"renderdoc": {
  "command": "<RETools>/.venv/Scripts/python.exe",
  "args": ["-X", "utf8", "<RETools>/rd_mcp.py"],
  "env": {"RD_LAYOUTS": "<path>/shader_layouts.hpp"}}}}
```

`RD_LAYOUTS` is the default header for `layout`; every call that takes a layout also takes `header`.

## Tools

`capture` is the name `rd_open` gave; it may be left out while one capture is open.

- `rd_open(path, name?)`, `rd_close(capture? | all)`, `rd_captures`: open for replay (a 200 MB D3D12 capture: about 2 s), close, list.
- `rd_draws(filter?, kind?, from_eid?, to_eid?, limit?)`: `eid  name  (numIndices, numInstances, groups=...)  -> outputs  [marker path]`.
  `filter` is a regex on name and marker path; `kind`: `all draws dispatches work markers copies clears`.
- `rd_state(event, section?)`: shaders, the pipeline object, `descriptors` (every descriptor the shaders use with the stages: a
  binding by name, a bindless one by heap index `heap[12]`, as RenderDoc's access feedback saw it), samplers, root signature,
  heaps, input assembly, render and depth targets, blend, depth, stencil, raster, viewport, scissor. Resources print as `name@id`.
- `rd_resources(filter?, type?, limit?)`: id, name, type, size, GPU address, format.
- `rd_buffer(resource [+ event] | event+stage+cbuffer, offset?, size?, layout?, count?, header?)`: a buffer's bytes after `event`
  (default: after the frame's last event), or the constant buffer bound at an event (D3D12 root constants too). With `layout`
  (`FrameHeader`, `bloom::Material`; a non-unique name is refused with candidates) `count` records are decoded by field name;
  otherwise a hex dump with u32 and float columns. At most 64 KiB as a dump and 4 MiB with a layout (`limited_to` says when cut).
- `rd_texture(event, out, resource? | slot?, mip?, slice?)`: a texture after the event, to PNG; a resource, the event's render
  target `slot` (`0`-`7`) or `depth`.
- `rd_diff(a?, event_a, b?, event_b, layouts?, header?, targets?, limit?)`: field by field, the action, the state, descriptors
  (two builds put the same resource at other heap indices; those indices travel in the constants, so a heap entry is compared by
  the resource it holds), the bytes of each constant buffer bound, decoded by `layouts` `{"ms:0": "Push"}` when given, else the
  differing 32-bit words. `targets=true` also compares the render and depth targets (SHA-1, min/max). NaN against NaN is no
  difference. Resource ids are ignored, names compared. Layout keys that matched nothing come back in `layouts_unused`.
- `rd_pixel_history(event, x, y, resource? | slot?, ...)`: every event up to `event` that touched the pixel, what failed
  (`backfaceCulled`, `depthTestFailed`, `shaderDiscarded` ...), values before and after.
- `rd_debug_pixel(event, x, y, ...)`, `rd_debug_vertex(event, vertex, ...)`: RenderDoc's shader debugger to the end (at most 200000
  steps): inputs, constant blocks, final value of every variable written, optional first N steps. Mesh and compute threads are
  not offered (RenderDoc 1.47 refused task+mesh pipelines).
- `rd_calls(from_eid, to_eid?, limit?)`: the API calls of those events with parameters as recorded.

## Layouts (`rd_layouts.py`)

`struct`s of a header in its namespaces with scalar fields (`float double [u]int8..64_t int unsigned bool`), fields of structs
declared before and arrays of either; offsets by C's natural alignment, **checked against the header's
`static_assert(offsetof(...))`/`sizeof`** with decimal values. A struct where they differ (pragma pack, alignas), one with
pointers, methods, unions or bitfields, and one with a field of a refused struct are refused (`no layout X (skipped: why)`).
`std::` types are taken as the plain ones. The header is parsed again when it changes.

## Limits

One replay process per capture, with a GPU device each: two or three at once are fine, not dozens. Bindless descriptors are the
ones RenderDoc's feedback reports for that event. `rd_diff` of targets says same/different with hashes, it does not count pixels
(`rd_texture` both and look). No capturing: take captures with RenderDoc itself (`renderdoccmd capture -w -c <file> <exe>` or the
UI). No cancellation of a long request (the server waits up to `RD_TIMEOUT`, then ends the worker).

Tests: `.venv\Scripts\python.exe tests\rd_test.py` (`run.py renderdoc`, core profile) covers layouts and output shape; with
`RD_TEST_CAPTURE=<a D3D12 .rdc>` also the server over stdio on a real capture.

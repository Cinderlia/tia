from pathlib import Path

p = Path("src/tia/dom/inject.py")
s = p.read_text()

start = s.index("    # ---- I2 Entry reconstruction: locate the page, then read its form ----")
end = s.index("    # ---- I3 Length budget: pick the widest writable column that fits the payload ----")
block = s[start:end]

replacements = [
    (
        '''        except ToolCallError as exc:
            stage("I2", False, f"GET failed: {exc}")
            result.verdict = "ENV_ERROR"
            return await _finish(kernel, result)''',
        '''        except ToolCallError as exc:
            stage("I2", False, f"GET failed: {exc}")
            return [], [], {}, page_url, "ENV_ERROR"''',
    ),
    (
        '''    if int(page.get("status", 0)) >= 400:
        stage("I2", False, f"entry HTTP {page.get('status')}")
        result.verdict = "PATH_UNREACHABLE"
        return await _finish(kernel, result)''',
        '''    if int(page.get("status", 0)) >= 400:
        stage("I2", False, f"entry HTTP {page.get('status')}")
        return [], [], {}, page_url, "PATH_UNREACHABLE"''',
    ),
    (
        '''    if not forms:
        stage("I2", False, "No POST form on page")
        result.verdict = "NO_HTTP_ENTRY"
        return await _finish(kernel, result)''',
        '''    if not forms:
        stage("I2", False, "No POST form on page")
        return [], [], {}, page_url, "NO_HTTP_ENTRY"''',
    ),
    (
        '''    if not candidates:
        stage("I2", False, f"form fields {sorted(set().union(*[set(f.fields) for f in forms]))} do not match params {params}")
        result.verdict = "ENTRY_AMBIGUOUS"
        return await _finish(kernel, result)''',
        '''    if not candidates:
        stage("I2", False, f"form fields {sorted(set().union(*[set(f.fields) for f in forms]))} do not match params {params}")
        return [], [], {}, page_url, "ENTRY_AMBIGUOUS"''',
    ),
]
for old, new in replacements:
    assert old in block, old[:60]
    block = block.replace(old, new)

assert "return await _finish" not in block

header = '''async def _stage_i2_entry(
    *,
    kernel: Kernel,
    base_url: str,
    sink: str,
    sink_file: str,
    sink_line: int,
    raw_slice: dict[str, Any],
    text: str,
    params: list[str],
    verify_url: str | None,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> tuple[list[_Form], list[str], dict[str, str], str, str]:
    """I2 Entry reconstruction: locate the write page, then read its form.

    Returns ``(forms, candidates, column_params, page_url, failed_verdict)``;
    the verdict is empty when an entry was found.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        data = await kernel.call(tool, arguments)
        return data if isinstance(data, dict) else {}

'''
func = header + block + "\n    return forms, candidates, column_params, page_url, \"\"\n\n\nasync def _run_inject("

new_call = '''    # ---- I2 Entry reconstruction: locate the page, then read its form ----
    forms, candidates, column_params, base_url, entry_failure = await _stage_i2_entry(
        kernel=kernel,
        base_url=base_url,
        sink=sink,
        sink_file=sink_file,
        sink_line=sink_line,
        raw_slice=raw_slice,
        text=text,
        params=params,
        verify_url=verify_url,
        notes=notes,
        stages=stages,
    )
    if entry_failure:
        result.verdict = entry_failure
        return await _finish(kernel, result)

'''
s = s[:start] + new_call + s[end:]
s = s.replace("async def _run_inject(", func, 1)
p.write_text(s)
print("patched")

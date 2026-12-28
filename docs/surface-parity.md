# Surface parity

Generated from the API action catalog and the curated CLI, TUI, and WebUI surface
catalogs. Catalogs live in `src/panel/surface/cli.json`,
`src/panel/surface/tui.json`, and `web/src/surface.json`. Each surface has its own
hand-authored catalog; API actions are never used to generate UI or navigation at
runtime. Gaps are tracked in `docs/surface-gaps.json` and enforced by
`tests/surface_parity.rs`. Remaining gaps are implemented manually, one surface
family at a time.

Refresh after changing catalogs or baselining new API additions:

```bash
SHEED_UPDATE_SURFACE_PARITY=1 cargo test --test surface_parity
```

## Summary

| Surface | Actions covered | Actions missing | Fields covered | Fields missing |
|---|---:|---:|---:|---:|
| CLI | 109 / 109 | 0 | 272 / 272 | 0 |
| TUI | 109 / 109 | 0 | 272 / 272 | 0 |
| WEB | 109 / 109 | 0 | 272 / 272 | 0 |

## CLI

### Missing actions

None.

### Missing fields on covered actions

None.

## TUI

### Missing actions

None.

### Missing fields on covered actions

None.

## WEB

### Missing actions

None.

### Missing fields on covered actions

None.


# NOVA Archive — Typography & Font Strategy

NOVA Archive uses native Windows 10/11 system fonts via Slint's `fontique` / `parley` / `harfrust` text shaping stack:

- **Latin / UI:** `Segoe UI Variable` (Windows 11) / `Segoe UI` (Windows 10)
- **Arabic (RTL):** `Segoe UI` Arabic glyphs with automatic OpenType cursive shaping via HarfRust/Parley, falling back to `Tahoma` / `Arial` when needed
- **Monospace (Checksums & Diagnostics):** `Cascadia Mono` / `Consolas`

Using native Windows system fonts keeps the installer lightweight, guarantees crisp ClearType/DirectWrite rendering across High-DPI displays (100%–250% scaling), and avoids third-party font redistribution restrictions.

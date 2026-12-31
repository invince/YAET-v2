# Keyboard shortcuts

`Ctrl` means `Ctrl` on Windows/Linux and `Cmd` on macOS.

| Shortcut | Action |
|---|---|
| `Ctrl+Shift+N` | New local terminal |
| `Ctrl+Shift+W` | Close current tab |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+Shift+Q` | Quick connect (add menu) |
| `Ctrl+Shift+P` | Toggle profiles menu |
| `Ctrl+Shift+S` | Toggle secrets menu |
| `Ctrl+Shift+T` | Toggle tunnels menu |
| `Ctrl+Shift+,` | Toggle settings |
| `Ctrl+Shift+A` | Toggle AI chat (open/focus/close) |
| `Ctrl+K` | Command palette |
| `Ctrl+Shift+F` | Find in terminal |
| `Ctrl+Shift+H` | Shortcut help |
| `Escape` | Close topmost help/menu overlay |
| `Ctrl+Shift+I` | Toggle DevTools — **development builds only** |

Notes:

- The application menu (Quit / Reload / Toggle DevTools / Check for Updates) is
  only created in development builds (`tauri::is_dev()`); production builds
  have no menu bar. The tray menu (Show YAET2 / Hide / Quit) is available in
  both.
- `Ctrl+Shift+I` used to toggle the AI chat; it was moved to `Ctrl+Shift+A` so
  the dev-only DevTools shortcut does not collide with it.
- An optional global shortcut (show/hide the main window from anywhere) can be
  set in settings as `general.globalShortcut`; nothing is registered when it is
  empty.

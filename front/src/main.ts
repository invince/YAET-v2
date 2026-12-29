import { bootstrapApplication } from '@angular/platform-browser';
import { AppComponent } from './app/app.component';
import { appConfig } from './app/app.config';
import { initTauriBridge, loadInitialConfigs } from './app/bridge/tauri-bridge';

/** Compatibility versions moved to app/compatibility.ts (import from there). */
export { Compatibility } from './app/compatibility';

initTauriBridge()
  .then(() => {
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'i') {
        e.preventDefault();
        import('@tauri-apps/api/core').then(({ invoke }) => invoke('open_devtools')).catch(console.error);
      }
    });
    return bootstrapApplication(AppComponent, appConfig);
  })
  .then((appRef) => {
    // v1 Electron main pushed settings/profiles/... at did-finish-load. All
    // config stores are constructed by the root component during bootstrap, so
    // emit the same one-shot events now. Do not wait for whenStable(): xterm /
    // timers keep the zone busy and would starve the initial config load.
    void loadInitialConfigs();
    return appRef;
  })
  .catch((err) => {
    console.error('[YAET] bootstrap failed', err);
    document.body.innerHTML =
      '<pre style="color:#f7768e;background:#1e1e1e;padding:16px;margin:0">' +
      `YAET failed to start:\n${String(err)}</pre>`;
  });

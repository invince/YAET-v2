import { bootstrapApplication } from '@angular/platform-browser';
import { AppComponent } from './app/app.component';
import { initTauriBridge } from './app/bridge/tauri-bridge';

initTauriBridge()
  .then(() => bootstrapApplication(AppComponent))
  .catch((err) => {
    console.error('[YAET] bootstrap failed', err);
    document.body.innerHTML =
      '<pre style="color:#f7768e;background:#1e1e1e;padding:16px;margin:0">' +
      `YAET failed to start:\n${String(err)}</pre>`;
  });

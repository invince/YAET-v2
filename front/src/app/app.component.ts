import { Component, signal } from '@angular/core';
import { TerminalComponent } from './terminal/terminal.component';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [TerminalComponent],
  template: `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <span class="dot"></span>
          <span class="name">YAET</span>
          <span class="version">{{ version() }}</span>
        </div>
        <div class="meta">
          <span>{{ platform() }}</span>
          <span class="config" [title]="configDir()">{{ configDir() }}</span>
        </div>
      </header>
      <main class="content">
        <app-terminal></app-terminal>
      </main>
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
        height: 100vh;
        background: #1e1e1e;
        color: #d6deeb;
      }
      .shell {
        display: flex;
        flex-direction: column;
        height: 100%;
      }
      .topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 8px 14px;
        background: #111318;
        border-bottom: 1px solid #2a2f3a;
        font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .dot {
        width: 9px;
        height: 9px;
        border-radius: 50%;
        background: #7aa2f7;
        box-shadow: 0 0 8px #7aa2f7;
      }
      .name {
        font-weight: 700;
        letter-spacing: 0.08em;
      }
      .version,
      .meta {
        color: #8b95a7;
      }
      .meta {
        display: flex;
        gap: 14px;
        min-width: 0;
      }
      .config {
        max-width: 42vw;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .content {
        flex: 1;
        min-height: 0;
      }
    `,
  ],
})
export class AppComponent {
  readonly version = signal('');
  readonly platform = signal('detecting platform…');
  readonly configDir = signal('');

  constructor() {
    const info = window.yaet?.info;
    if (info) {
      this.version.set(`v${info.version}`);
      this.platform.set(`${info.platform} (${info.arch})`);
      this.configDir.set(info.configDir);
    } else {
      this.version.set(window.yaet?.isTauri ? '' : 'browser preview');
      this.platform.set(`platform: ${window.electronAPI?.platform ?? 'unknown'}`);
    }
  }
}

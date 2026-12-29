import {
  AfterViewInit,
  Component,
  ElementRef,
  Input,
  NgZone,
  OnDestroy,
  ViewChild,
  signal,
} from '@angular/core';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { WebglAddon } from '@xterm/addon-webgl';
import { base64ToBytes } from '../bridge/tauri-bridge';

function newSessionId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `pty-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

@Component({
  selector: 'app-terminal',
  standalone: true,
  template: `
    <div class="terminal-wrap">
      <div class="terminal-status">
        <span>{{ status() }}</span>
        <span class="spacer"></span>
        <span>{{ renderer() }}</span>
        <span>{{ columns() }}x{{ rows() }}</span>
        <span>{{ latency() }}</span>
      </div>
      <div #host class="terminal-host"></div>
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
        height: 100%;
        min-height: 0;
      }
      .terminal-wrap {
        display: flex;
        flex-direction: column;
        height: 100%;
        min-height: 0;
        background: #1e1e1e;
      }
      .terminal-status {
        display: flex;
        gap: 12px;
        align-items: center;
        padding: 4px 10px;
        font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        color: #9aa4b2;
        background: #16181d;
        border-bottom: 1px solid #2a2f3a;
      }
      .spacer {
        flex: 1;
      }
      .terminal-host {
        flex: 1;
        min-height: 0;
        padding: 6px 4px 4px 8px;
        overflow: hidden;
      }
      .terminal-host ::ng-deep .xterm {
        height: 100%;
      }
    `,
  ],
})
export class TerminalComponent implements AfterViewInit, OnDestroy {
  @ViewChild('host', { static: true }) host!: ElementRef<HTMLDivElement>;
  @Input() mode: 'local' | 'ssh' = 'local';
  @Input() profileId: string | null = null;
  @Input() profileName: string | null = null;

  readonly status = signal('starting…');
  readonly renderer = signal('renderer: …');
  readonly columns = signal(80);
  readonly rows = signal(24);
  readonly latency = signal('');

  private readonly sessionId = newSessionId();
  private terminal?: Terminal;
  private fitAddon?: FitAddon;
  private resizeObserver?: ResizeObserver;
  private disposed = false;
  private ready = false;
  private pendingInputAt: number | null = null;

  constructor(private readonly zone: NgZone) {}

  async ngAfterViewInit(): Promise<void> {
    const bridge = window.yaet;
    const terminal = new Terminal({
      cursorBlink: true,
      convertEol: false,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
      fontSize: 14,
      scrollback: 5000,
      theme: {
        background: '#1e1e1e',
        foreground: '#d6deeb',
        cursor: '#7aa2f7',
        selectionBackground: '#3a4a63',
      },
    });
    this.terminal = terminal;

    const fitAddon = new FitAddon();
    this.fitAddon = fitAddon;
    terminal.loadAddon(fitAddon);
    terminal.loadAddon(new WebLinksAddon());

    terminal.open(this.host.nativeElement);
    const rendererName = await this.tryWebgl(terminal);
    this.renderer.set(`renderer: ${rendererName}`);

    fitAddon.fit();
    terminal.focus();

    this.resizeObserver = new ResizeObserver(() => {
      if (this.disposed) return;
      try {
        fitAddon.fit();
      } catch {
        // host not laid out yet
      }
    });
    this.resizeObserver.observe(this.host.nativeElement);

    terminal.onResize(({ cols, rows }) => {
      this.columns.set(cols);
      this.rows.set(rows);
      if (this.ready) {
        void window.yaet.pty.resize(this.sessionId, cols, rows).catch((err) => {
          terminal.writeln(`\r\n[resize failed] ${String(err)}`);
        });
      }
    });

    terminal.onData((input) => {
      if (!this.ready) return;
      this.pendingInputAt = performance.now();
      void window.yaet.pty.write(this.sessionId, input).catch((err) => {
        terminal.writeln(`\r\n[input failed] ${String(err)}`);
      });
    });

    if (!bridge.isTauri) {
      this.status.set('browser preview (no Tauri runtime)');
      terminal.writeln('YAET v2 requires the Tauri shell for a local terminal.');
      terminal.writeln('Run `npm run dev` in the repository root (or `cargo tauri dev`).');
      return;
    }

    const initialCols = terminal.cols || 80;
    const initialRows = terminal.rows || 24;
    try {
      if (this.mode === 'ssh') {
        this.status.set('opening ssh…');
        await window.yaet.pty.openSsh(
          {
            id: this.sessionId,
            cols: initialCols,
            rows: initialRows,
            profileId: this.profileId,
            profileName: this.profileName,
          },
          (event) => {
            this.zone.run(() => this.handlePtyEvent(event));
          },
        );
      } else {
        this.status.set('opening shell…');
        await window.yaet.pty.open(
          {
            id: this.sessionId,
            cols: initialCols,
            rows: initialRows,
          },
          (event) => {
            this.zone.run(() => this.handlePtyEvent(event));
          },
        );
      }
      this.ready = true;
      this.status.set('connected');
      const fitted = fitAddon.proposeDimensions();
      if (fitted && fitted.cols > 0 && fitted.rows > 0) {
        terminal.resize(fitted.cols, fitted.rows);
      }
    } catch (err) {
      this.status.set(`failed: ${String(err)}`);
      terminal.writeln(`\r\n[failed to open terminal] ${String(err)}`);
    }
  }

  private async tryWebgl(terminal: Terminal): Promise<string> {
    try {
      const webgl = new WebglAddon();
      webgl.onContextLoss(() => webgl.dispose());
      terminal.loadAddon(webgl);
      return 'webgl';
    } catch (err) {
      console.warn('[yaet] WebGL renderer unavailable, using DOM renderer', err);
      return 'canvas/dom';
    }
  }

  private handlePtyEvent(event: { type: string; data?: string; code?: number | null; message?: string }): void {
    const terminal = this.terminal;
    if (!terminal) return;
    switch (event.type) {
      case 'data': {
        if (event.data) {
          terminal.write(base64ToBytes(event.data));
        }
        if (this.pendingInputAt != null) {
          const delta = performance.now() - this.pendingInputAt;
          this.pendingInputAt = null;
          this.latency.set(`echo ${delta.toFixed(1)} ms`);
        }
        break;
      }
      case 'exit': {
        this.ready = false;
        this.status.set(`shell exited (${event.code ?? 'unknown'})`);
        terminal.writeln(`\r\n[process exited with code ${event.code ?? 'unknown'}]`);
        break;
      }
      case 'error': {
        this.status.set(`error: ${event.message ?? 'unknown'}`);
        terminal.writeln(`\r\n[pty error] ${event.message ?? 'unknown'}`);
        break;
      }
    }
  }

  ngOnDestroy(): void {
    this.disposed = true;
    this.ready = false;
    this.resizeObserver?.disconnect();
    this.terminal?.dispose();
    if (window.yaet?.isTauri) {
      void window.yaet.pty.close(this.sessionId).catch(() => undefined);
    }
  }
}

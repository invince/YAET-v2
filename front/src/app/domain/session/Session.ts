import {Profile} from '../profile/Profile';
import {v4 as uuidv4} from 'uuid';
import {TabService} from '../../services/tab.service';

export class Session {
  readonly id: string = uuidv4(); // uuid
  /**
   * Terminal geometry captured by the UI right before open().
   * Plugin sessions forward it in the open payload so the backend can
   * size the pty correctly from the start (no resize race).
   */
  pendingTerminalSize?: { cols: number; rows: number };
  /** Set by file-explorer sessions once backend registration has finished. */
  ready?: Promise<void>;
  private readyListeners: Array<() => void> = [];

  /** Register a callback fired once the backend session is ready (retry-safe). */
  onReady(listener: () => void): void {
    this.readyListeners.push(listener);
  }

  protected notifyReady(): void {
    for (const listener of this.readyListeners.splice(0)) {
      try { listener(); } catch (e) { console.error('[session] ready listener failed', e); }
    }
  }
  constructor(public profile: Profile, public profileType: string, protected tabService: TabService) {
  }

  open(...args: any): void {
    this.tabService.connected(this.id);
  };

  close(...args: any): void {
    this.tabService.disconnected(this.id);
  };

  clone(): Session {
    return new Session(this.profile, this.profileType, this.tabService);
  }
}

import {SftpService} from '../services/sftp.service';
import {TabService} from '../../../../src/app/services/tab.service';
import {Profile} from '../../../../src/app/domain/profile/Profile';
import {Session} from '../../../../src/app/domain/session/Session';
import {HostKeyApprovalService} from '../../../../src/app/services/host-key-approval.service';

export class SftpSession extends Session {

  constructor(profile: Profile, profileType: string,
    tabService: TabService,
    private sftpService: SftpService,
    private hostKeyApproval?: HostKeyApprovalService,
  ) {
    super(profile, profileType, tabService);
  }


  override close(): void {
    const ipc = (window as any).electronAPI;
    if (ipc?.invoke) {
      void ipc.invoke('file-explorer.close', { id: this.id }).catch(() => undefined);
    }
    super.close();
  }

  private attemptOpen(trustOnce?: unknown): Promise<void> {
    return Promise.resolve(this.sftpService.connect(
      this.id,
      this.profile.getProfile('SSH_TERMINAL'),
      this.profile.proxyId,
      this.profile,
      trustOnce,
    )).then(() => undefined);
  }

  override async open(): Promise<void> {
    // The first list request must not race the backend registration: wait for
    // session.fe.<proto>.register before the file list is rendered (#321).
    this.hostKeyApproval?.registerSession(this.id, {
      retry: (extra) => {
        void this.attemptOpen(extra?.['trustOnce'])
          .then(() => {
            this.hostKeyApproval?.unregisterSession(this.id);
            super.open();
            this.notifyReady();
          })
          .catch((err) => console.error('[file-explorer] retry failed', err));
      },
      abort: () => {
        this.hostKeyApproval?.unregisterSession(this.id);
        this.tabService.removeById(this.id);
      },
    });
    try {
      await this.attemptOpen();
      this.hostKeyApproval?.unregisterSession(this.id);
      super.open();
      this.notifyReady();
    } catch (err: any) {
      const code = err?.code ?? (typeof err === 'string' ? (err.match(/HOST_KEY_(?:UNKNOWN|CHANGED)/)?.[0]) : undefined);
      if (code !== 'HOST_KEY_UNKNOWN' && code !== 'HOST_KEY_CHANGED') {
        this.hostKeyApproval?.unregisterSession(this.id);
        // Keep open() from rejecting unhandled; the tab stays in error state.
        console.error('[file-explorer] open failed', err);
      }
      // Host-key approval modal is now open; retry/abort hooks are registered.
    }
  }

}

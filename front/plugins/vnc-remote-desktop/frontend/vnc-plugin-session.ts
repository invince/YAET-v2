import {ElementRef} from '@angular/core';
import {Profile} from '../../../src/app/domain/profile/Profile';
import {Session} from '../../../src/app/domain/session/Session';
import {TabService} from '../../../src/app/services/tab.service';
import {VncService} from './services/vnc.service';
import {NgxSpinnerService} from 'ngx-spinner';
import {NotificationService} from '../../../src/app/services/notification.service';

export class VncPluginSession extends Session {

  constructor(profile: Profile, profileType: string,
              tabService: TabService,
              private vncService: VncService,
              private spinner: NgxSpinnerService,
              private notification: NotificationService,
  ) {
    super(profile, profileType, tabService);
  }

  override close(): void {
    this.vncService.disconnect(this.id);
    super.close();
  }

  override open(vncContainer: ElementRef): void {
    this.spinner.show();
    this.vncService.connect(this.id, this.profile?.getProfile('VNC_REMOTE_DESKTOP'), vncContainer)
      .then(
        () => {
          this.spinner.hide();
          this.tabService.connected(this.id);
        }
      ).catch(
      err => {
        this.spinner.hide();
        console.error('[vnc] connect error', err);
        const parts: string[] = [];
        const push = (v: unknown) => { if (typeof v === 'string' && v && v !== '[object Object]') parts.push(v); };
        push(err?.message);
        push(err?.error);
        if (typeof err === 'string') push(err);
        try { push(String(err)); } catch {}
        const message = parts.find(Boolean) || JSON.stringify(err);
        this.notification.error('ERROR: ' + (message || 'Unknown VNC error'));
      }
    );
    super.open();
  }
}

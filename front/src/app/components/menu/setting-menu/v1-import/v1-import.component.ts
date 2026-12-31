import {ChangeDetectionStrategy, Component, OnInit} from '@angular/core';
import {MatButton} from '@angular/material/button';
import {MatIcon} from '@angular/material/icon';
import {MatDialog} from '@angular/material/dialog';
import {TranslateModule, TranslateService} from '@ngx-translate/core';
import {
  ElectronService,
  V1ImportPreview,
  V1ImportReport,
} from '../../../../services/electron/electron.service';
import {LogService} from '../../../../services/log.service';
import {NotificationService} from '../../../../services/notification.service';
import {ConfirmationComponent} from '../../../confirmation/confirmation.component';

/**
 * v1 → v2 migration wizard. Preview is read-only; import copies the
 * allowlisted v1 config files into the v2 directory (backing up any existing
 * target file as `.bak` and never touching the v1 directory).
 */
@Component({
  selector: 'app-v1-import',
  standalone: true,
  imports: [MatIcon, MatButton, TranslateModule],
  templateUrl: './v1-import.component.html',
  changeDetection: ChangeDetectionStrategy.Eager,
})
export class V1ImportComponent implements OnInit {
  preview: V1ImportPreview | null = null;
  report: V1ImportReport | null = null;
  loading = false;
  running = false;

  constructor(
    private electron: ElectronService,
    private notification: NotificationService,
    private log: LogService,
    private translate: TranslateService,
    private dialog: MatDialog,
  ) {}

  ngOnInit(): void {
    void this.refresh();
  }

  async refresh(): Promise<void> {
    this.loading = true;
    this.report = null;
    try {
      this.preview = await this.electron.previewV1Import();
    } catch (err) {
      this.log.warn('v1 import preview failed: ' + err);
      this.notification.error(this.translate.instant('V1_IMPORT.PREVIEW_FAIL'));
    } finally {
      this.loading = false;
    }
  }

  importData(): void {
    if (!this.preview?.sourceExists || this.preview.importable === 0) return;
    const dialogRef = this.dialog.open(ConfirmationComponent, {
      width: '420px',
      data: {
        message: this.translate.instant('V1_IMPORT.CONFIRM', {
          from: this.preview.from,
          to: this.preview.to,
        }),
      },
    });
    dialogRef.afterClosed().subscribe(async (confirmed) => {
      if (!confirmed) return;
      this.running = true;
      try {
        this.report = await this.electron.runV1Import();
        if (this.report.failed > 0) {
          this.notification.error(this.translate.instant('V1_IMPORT.DONE_WITH_ERRORS', {
            imported: this.report.imported,
            failed: this.report.failed,
          }));
        } else {
          this.notification.success(this.translate.instant('V1_IMPORT.DONE', {
            imported: this.report.imported,
          }));
        }
        // Config changed on disk: reload the frontend stores.
        await this.electron.reloadSettings();
      } catch (err) {
        this.log.warn('v1 import failed: ' + err);
        this.notification.error(this.translate.instant('V1_IMPORT.RUN_FAIL'));
      } finally {
        this.running = false;
      }
    });
  }

  formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }
}

import {Component, OnInit, ChangeDetectionStrategy} from '@angular/core';
import {MatDialogModule, MatDialogRef} from '@angular/material/dialog';
import {MatButton} from '@angular/material/button';
import {MatCheckbox} from '@angular/material/checkbox';
import {MatIcon} from '@angular/material/icon';
import {MatProgressSpinner} from '@angular/material/progress-spinner';
import {FormsModule} from '@angular/forms';

import {TranslateModule, TranslateService} from '@ngx-translate/core';
import {fillTranslationParams} from '../../../services/i18n/fill-params';

interface ExamplePlugin {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  profileType: string;
  icon: string;
  installed: boolean;
  selected: boolean;
}

@Component({
    selector: 'app-example-plugin-install',
    imports: [
    FormsModule,
    MatDialogModule,
    MatButton,
    MatCheckbox,
    MatIcon,
    MatProgressSpinner,
    TranslateModule
],
    templateUrl: './example-plugin-install.component.html',
    changeDetection: ChangeDetectionStrategy.Eager,
    styleUrl: './example-plugin-install.component.scss'
})
export class ExamplePluginInstallComponent implements OnInit {

  examples: ExamplePlugin[] = [];
  loading = true;
  error = '';
  installing = false;
  externalDir = '';

  constructor(
    public dialogRef: MatDialogRef<ExamplePluginInstallComponent>,
    private translate: TranslateService,
  ) {}

  ngOnInit(): void {
    this.load();
  }

  get installable(): ExamplePlugin[] {
    return this.examples.filter(e => !e.installed);
  }

  get anySelected(): boolean {
    return this.installable.some(e => e.selected);
  }

  /** Install target shown in the description, with the home dir abbreviated. */
  get targetDir(): string {
    const d = this.externalDir;
    if (!d) return '~/.yaet2/plugins';
    return d.replace(/^(\/home\/[^/]+|\/Users\/[^/]+|[A-Za-z]:\\Users\\[^\\]+)/, '~');
  }

  /**
   * Translated description with the install dir filled in. ngx-translate 17
   * drops the pipe's params here (see services/i18n/fill-params.ts), so the
   * placeholder is filled in TypeScript instead of leaving a literal "{dir}".
   */
  get descText(): string {
    return fillTranslationParams(
      this.translate.instant('SETTINGS.PLUGIN_INSTALL_DESC'),
      { dir: this.targetDir },
    );
  }

  async load(): Promise<void> {
    this.loading = true;
    this.error = '';
    try {
      const ipc = (window as any).electronAPI;
      const list: any[] = await ipc?.invoke('plugins.listExamples') ?? [];
      this.examples = list.map(e => ({...e, selected: !e.installed}));
      // Show the real install target (its config dir differs between builds:
      // ~/.yaet2 in a release, ~/.yaet2-debug in a dev build).
      try {
        const dir = await ipc?.invoke('plugins.getExternalDir');
        if (typeof dir === 'string' && dir) {
          this.externalDir = dir;
        }
      } catch { /* keep the raw placeholder */ }
    } catch (err: any) {
      this.error = err?.message || 'Failed to load example plugins';
    } finally {
      this.loading = false;
    }
  }

  toggleAll(checked: boolean): void {
    for (const e of this.installable) {
      e.selected = checked;
    }
  }

  get allSelected(): boolean {
    const avail = this.installable;
    return avail.length > 0 && avail.every(e => e.selected);
  }

  async install(): Promise<void> {
    const ids = this.installable.filter(e => e.selected).map(e => e.id);
    if (ids.length === 0) return;
    this.installing = true;
    this.error = '';
    try {
      const ipc = (window as any).electronAPI;
      const result = await ipc?.invoke('plugins.installExamples', ids);
      this.dialogRef.close(result);
    } catch (err: any) {
      this.error = err?.message || 'Install failed';
    } finally {
      this.installing = false;
    }
  }

  onClose(): void {
    this.dialogRef.close(null);
  }
}

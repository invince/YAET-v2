import {AfterViewInit, ChangeDetectionStrategy, Component, Input, SimpleChanges} from '@angular/core';

import {ReactiveFormsModule, Validators} from '@angular/forms';
import {TranslateModule} from '@ngx-translate/core';
import {MatFormFieldModule} from '@angular/material/form-field';
import {MatInput} from '@angular/material/input';
import {MatIcon} from '@angular/material/icon';
import {MatIconButton} from '@angular/material/button';
import {MatSelectModule} from '@angular/material/select';
import {MatSlideToggleModule} from '@angular/material/slide-toggle';
import {CdkTextareaAutosize} from '@angular/cdk/text-field';
import {AuthType, SecretType} from '../../../../domain/Secret';
import {RemoteTerminalProfile} from '../../../../domain/profile/RemoteTerminalProfile';
import {Profile} from '../../../../domain/profile/Profile';
import {ProfileService} from '../../../../services/profile.service';
import {ProfileFormBase, profileFormProviders} from '../../../forms/profile-form.base';
import {FormModelBridge} from '../../../../utils/model-form.bridge';
import {AuthValue, mergeAuth, pickAuth} from '../../../../utils/AuthValidators';
import {AuthFormComponent} from '../auth-form.component';

@Component({
  selector: 'app-remote-terminal-profile-form',
  imports: [
    ReactiveFormsModule,
    TranslateModule,
    MatFormFieldModule,
    MatInput,
    MatIcon,
    MatIconButton,
    MatSelectModule,
    MatSlideToggleModule,
    CdkTextareaAutosize,
    AuthFormComponent
],
  providers: profileFormProviders(() => RemoteTerminalProfileFormComponent),
  templateUrl: './remote-terminal-profile-form.component.html',
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './remote-terminal-profile-form.component.scss'
})
export class RemoteTerminalProfileFormComponent extends ProfileFormBase<RemoteTerminalProfile> implements AfterViewInit {

  @Input() type!: string;
  @Input() supportedSecretType: SecretType[] = [SecretType.LOGIN_PASSWORD, SecretType.SSH_KEY];

  readonly AUTH_OPTIONS: AuthType[] = [AuthType.NA, AuthType.LOGIN, AuthType.SECRET];

  protected override readonly bridge = new FormModelBridge<RemoteTerminalProfile>([
    {form: 'host', validators: [Validators.required], defaultValue: () => ''},
    {form: 'port', validators: [Validators.required], defaultValue: () => this.defaultPort()},
    {
      form: 'path',
      model: 'initPath',
      defaultValue: () => '',
      visibleWhen: () => this.type !== 'telnet',
    },
    {
      form: 'cmd',
      model: 'initCmd',
      defaultValue: () => '',
      visibleWhen: () => this.type !== 'scp' && this.type !== 'telnet',
    },
    {
      form: 'jumperProfileId',
      defaultValue: () => '',
      visibleWhen: () => this.type !== 'telnet' && this.type !== 'scp' && this.type !== 'winrm',
    },
    {
      form: 'useHttps',
      defaultValue: () => false,
      visibleWhen: () => this.type === 'winrm',
    },
    {
      form: 'auth',
      fromModel: (_value, model) => pickAuth(model, AuthType.LOGIN),
      toModel: (value, model) => mergeAuth(model, value as AuthValue),
    },
  ]);

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['type'] && this.form) {
      this.form.updateValueAndValidity();
    }
  }

  protected override createEmptyModel(): RemoteTerminalProfile {
    return new RemoteTerminalProfile(this.defaultPort());
  }

  ngAfterViewInit(): void {
    // WinRM over TLS listens on 5986, plain WinRM on 5985; follow the toggle
    // while the port still sits on the other default (a custom port is kept).
    this.form?.get('useHttps')?.valueChanges.subscribe((https: boolean) => {
      const port = this.form.get('port')?.value;
      if (https && port === 5985) {
        this.form.get('port')?.setValue(5986);
      } else if (!https && port === 5986) {
        this.form.get('port')?.setValue(5985);
      }
    });
  }

  filterJumperProfiles(): Profile[] {
    const all = this.profileService?.profilesCopy?.profiles || [];
    return all.filter(one => one.profileType === 'SSH_TERMINAL');
  }

  private defaultPort(): number {
    if (this.type === 'telnet') return 23;
    if (this.type === 'winrm') return 5985;
    return 22;
  }

  constructor(public profileService: ProfileService) {
    super();
  }
}

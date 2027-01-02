import {AbstractRemoteConnectionProfile} from './AbstractRemoteConnectionProfile';
import {TunnelRule} from './TunnelRule';

export class RemoteTerminalProfile extends AbstractRemoteConnectionProfile{
  public initCmd?: string;
  public initPath?: string;

  /** SSH port-forwarding rules (A1). Only honored for SSH_TERMINAL profiles. */
  public tunnels?: TunnelRule[];

  /** Bastion/jumper host: id of another SSH_TERMINAL profile used as jump host. */
  public jumperProfileId?: string;

  /** WinRM only: use WinRM over TLS (HTTPS, default port 5986) instead of plain HTTP. */
  public useHttps?: boolean;

  constructor(port: number = 22) {
    super();
    this.port = port;
  }

}

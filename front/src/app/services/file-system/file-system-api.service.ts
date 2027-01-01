import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { from, Observable, switchMap } from 'rxjs';
import {NODE_EXPRESS_API_ROOT} from '../electron/ElectronConstant';
import {PluginRegistryService} from '../../plugin/services/plugin-registry.service';

/** File-explorer protocols implemented natively (Tauri commands). */
const BUILTIN_PROTOS = ['scp', 'sftp', 'ftp', 'samba'];

export interface FileItem {
    name: string;
    type: 'file' | 'folder';
    isFile: boolean;
    size: number;
    dateModified: string;
    permission?: string;
}

export interface FileSystemResponse {
    cwd: {
        name: string;
        type: string;
    };
    files: FileItem[];
    error?: {
        code: number;
        message: string;
    };
}

@Injectable({
    providedIn: 'root'
})
export class FileSystemApiService {

    constructor(private http: HttpClient, private plugins: PluginRegistryService) { }

  /**
   * The v1 renderer calls the local Express API (`http://localhost:13012/api/v1/...`)
   * for file-explorer operations. In v2 there is no Node/Express server: the
   * Tauri bridge exposes the same operations over IPC, resolving credentials
   * from the saved profile server-side.
   *
   * External plugin file explorers (WebDAV, S3, …) declare `fe.list.<proto>` /
   * `fe.read.<proto>` / … channels and run in their own sidecar; those URLs are
   * routed through `plugins.rpc` instead.
   */
  private tauriApi(): ElectronApiLike | null {
    if (typeof window === 'undefined') return null;
    const yaet = (window as any).yaet;
    if (!yaet?.isTauri) return null;
    return (window as any).electronAPI ?? null;
  }

  private parseRemoteUrl(url: string): { proto: string; kind: 'file' | 'upload' | 'download' | 'open'; id: string } | null {
    if (!url.startsWith(NODE_EXPRESS_API_ROOT)) return null;
    const rest = url.slice(NODE_EXPRESS_API_ROOT.length);
    const match = rest.match(/^\/v1\/([a-z0-9-]+)\/(?:(upload|download|open)\/)?([^/?#]+)$/i);
    if (!match) return null;
    return {
      proto: match[1].toLowerCase(),
      kind: (match[2] as 'upload' | 'download' | 'open') ?? 'file',
      id: decodeURIComponent(match[3]),
    };
  }

  /** Plugin id serving `proto` (`webdav` → WEBDAV_FILE_EXPLORER), or null. */
  private pluginForProto(proto: string): string | null {
    if (BUILTIN_PROTOS.includes(proto)) return null;
    const profileType = `${proto.toUpperCase().replace(/-/g, '_')}_FILE_EXPLORER`;
    return this.plugins.getExternalPlugin(profileType)?.id ?? null;
  }

  private async pluginCall<T>(api: ElectronApiLike, pluginId: string, channel: string, data: unknown): Promise<T> {
    if (!api.pluginRpc) throw new Error('plugin rpc unavailable');
    const reply = await api.pluginRpc({ pluginId, kind: 'invoke', channel, data });
    if (reply && reply.ok === false) {
      const err: any = new Error((reply.error && reply.error.message) || 'plugin call failed');
      err.code = reply.error && reply.error.code;
      throw err;
    }
    return (reply ? reply.data : null) as T;
  }

  private static joinPath(path: string, name: string): string {
    const base = (path || '/').replace(/\/+$/, '');
    const tail = name.replace(/^\/+/, '');
    return tail ? `${base}/${tail}` : base || '/';
  }

  private static toResponse(path: string, files: FileItem[]): FileSystemResponse {
    return { cwd: { name: path || '/', type: 'folder' }, files };
  }

  private async pluginList(api: ElectronApiLike, pluginId: string, proto: string, id: string, path: string): Promise<FileSystemResponse> {
    const raw = await this.pluginCall<any[]>(api, pluginId, `fe.list.${proto}`, { sessionId: id, path: path || '/' });
    const files: FileItem[] = (Array.isArray(raw) ? raw : []).map((f: any) => ({
      name: String(f?.name ?? ''),
      type: f?.type === 'folder' ? 'folder' : 'file',
      isFile: f?.isFile !== undefined ? !!f.isFile : f?.type !== 'folder',
      size: Number(f?.size ?? 0),
      dateModified: String(f?.dateModified ?? f?.mtime ?? ''),
      permission: f?.permission,
    }));
    return FileSystemApiService.toResponse(path || '/', files);
  }

  private invokeTauri<T>(api: ElectronApiLike, channel: string, payload: unknown): Promise<T> {
    return api.invoke(channel, payload) as Promise<T>;
  }

  private base64ToBlob(data: string, mime: string): Blob {
    const binary = atob(data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new Blob([bytes], { type: mime || 'application/octet-stream' });
  }

  private blobToBase64(blob: Blob): Promise<string> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || '');
        const comma = result.indexOf(',');
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.onerror = () => reject(reader.error ?? new Error('Failed to read file'));
      reader.readAsDataURL(blob);
    });
  }

    read(url: string, path: string): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from(this.pluginList(api, pluginId, target.proto, target.id, path));
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'read', path,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'read',
            path: path,
            showHiddenItems: true,
            data: []
        });
    }

    create(url: string, path: string, name: string, type: 'folder' | 'file'): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            // The example plugin SDK exposes list/read/write/delete/rename only;
            // there is no mkdir channel, so fail with a readable message instead
            // of falling through to the dead local Express server.
            return from(Promise.reject(new Error(`${target.proto.toUpperCase()} does not support creating ${type}s`)));
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'create', path, name, type,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'create',
            path: path,
            name: name,
            type: type,
            data: []
        });
    }

    delete(url: string, path: string, items: FileItem[]): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from((async () => {
                for (const item of items) {
                    await this.pluginCall(api, pluginId, `fe.delete.${target.proto}`, {
                        sessionId: target.id, path: FileSystemApiService.joinPath(path, item.name),
                    });
                }
                return FileSystemApiService.toResponse(path, []);
            })());
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'delete', path, data: items,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'delete',
            path: path,
            data: items
        });
    }

    rename(url: string, path: string, name: string, newName: string): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from(this.pluginCall(api, pluginId, `fe.rename.${target.proto}`, {
                sessionId: target.id,
                oldPath: FileSystemApiService.joinPath(path, name),
                newPath: FileSystemApiService.joinPath(path, newName),
            }).then(() => FileSystemApiService.toResponse(path, [])));
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'rename', path, name, newName,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'rename',
            path: path,
            name: name,
            newName: newName,
            data: []
        });
    }

    download(url: string, path: string, names: string[]): Observable<Blob> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from(this.pluginCall<string>(api, pluginId, `fe.read.${target.proto}`, {
                sessionId: target.id, path: FileSystemApiService.joinPath(path, names[0] ?? ''),
            }).then(data => this.base64ToBlob(data || '', '')));
        }
        if (api && target && (target.kind === 'download' || target.kind === 'open')) {
            return from(this.invokeTauri<{ filename: string; mime: string; data: string }>(
                api, 'file-explorer.download', { id: target.id, path, names },
            )).pipe(switchMap(result => [this.base64ToBlob(result.data, result.mime)]));
        }
        const payload = {
            path: path,
            names: names
        };
        return this.http.post(url, { downloadInput: JSON.stringify(payload) }, { responseType: 'blob' });
    }

    upload(url: string, path: string, file: File, overwrite: boolean = false): Observable<any> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from(this.blobToBase64(file).then(content =>
                this.pluginCall(api, pluginId, `fe.write.${target.proto}`, {
                    sessionId: target.id, path: FileSystemApiService.joinPath(path, file.name), content,
                }),
            ));
        }
        if (api && target?.kind === 'upload') {
            return from(this.blobToBase64(file).then(dataBase64 =>
                this.invokeTauri(api, 'file-explorer.upload', {
                    id: target.id, path, filename: file.name, dataBase64, overwrite,
                }),
            ));
        }
        const formData = new FormData();
        formData.append('data', JSON.stringify({ name: path }));
        formData.append('filename', file.name);
        formData.append('uploadFiles', file);
        if (overwrite) {
            formData.append('overwrite', 'true');
        }

        return this.http.post(url, formData);
    }

    copy(url: string, sourcePath: string, targetPath: string, names: string[]): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from(Promise.reject(new Error(`${target.proto.toUpperCase()} does not support copy`)));
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'copy', path: sourcePath, targetPath, names,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'copy',
            path: sourcePath,
            targetPath: targetPath,
            names: names,
            data: []
        });
    }

    move(url: string, sourcePath: string, targetPath: string, names: string[]): Observable<FileSystemResponse> {
        const api = this.tauriApi();
        const target = api ? this.parseRemoteUrl(url) : null;
        const pluginId = api && target ? this.pluginForProto(target.proto) : null;
        if (api && target && pluginId) {
            return from((async () => {
                for (const name of names) {
                    await this.pluginCall(api, pluginId, `fe.rename.${target.proto}`, {
                        sessionId: target.id,
                        oldPath: FileSystemApiService.joinPath(sourcePath, name),
                        newPath: FileSystemApiService.joinPath(targetPath, name),
                    });
                }
                return FileSystemApiService.toResponse(targetPath, []);
            })());
        }
        if (api && target?.kind === 'file') {
            return from(this.invokeTauri<FileSystemResponse>(api, 'file-explorer.op', {
                id: target.id, action: 'move', path: sourcePath, targetPath, names,
            }));
        }
        return this.http.post<FileSystemResponse>(url, {
            action: 'move',
            path: sourcePath,
            targetPath: targetPath,
            names: names,
            data: []
        });
    }
}


interface ElectronApiLike {
  invoke(channel: string, data?: unknown): Promise<unknown>;
  send?(channel: string, data?: unknown): void;
  pluginRpc?(request: { pluginId: string; kind: string; channel: string; data?: unknown }): Promise<any>;
}

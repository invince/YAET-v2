import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { from, Observable, switchMap } from 'rxjs';
import {NODE_EXPRESS_API_ROOT} from '../electron/ElectronConstant';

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

    constructor(private http: HttpClient) { }

  /**
   * The v1 renderer calls the local Express API (`http://localhost:13012/api/v1/...`)
   * for file-explorer operations. In v2 there is no Node/Express server: the
   * Tauri bridge exposes the same operations over IPC, resolving credentials
   * from the saved profile server-side.
   */
  private tauriApi(): ElectronApiLike | null {
    if (typeof window === 'undefined') return null;
    const yaet = (window as any).yaet;
    if (!yaet?.isTauri) return null;
    return (window as any).electronAPI ?? null;
  }

  private parseRemoteUrl(url: string): { kind: 'file' | 'upload' | 'download' | 'open'; id: string } | null {
    if (!url.startsWith(NODE_EXPRESS_API_ROOT)) return null;
    const rest = url.slice(NODE_EXPRESS_API_ROOT.length);
    const match = rest.match(/^\/v1\/(?:scp|sftp|ftp|samba)\/(upload|download|open)\/([^/?#]+)$/);
    if (match) {
      const kind = match[1] as 'upload' | 'download' | 'open';
      return { kind, id: decodeURIComponent(match[2]) };
    }
    const plain = rest.match(/^\/v1\/(?:scp|sftp|ftp|samba)\/([^/?#]+)$/);
    if (plain) return { kind: 'file', id: decodeURIComponent(plain[1]) };
    return null;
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
}

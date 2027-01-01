import {firstValueFrom, of} from 'rxjs';
import {NODE_EXPRESS_API_ROOT} from '../electron/ElectronConstant';
import {FileSystemApiService} from './file-system-api.service';

describe('FileSystemApiService (Tauri file-explorer bridge)', () => {
  let invoke: jasmine.Spy;
  let pluginRpc: jasmine.Spy;
  let http: {post: jasmine.Spy};
  let service: FileSystemApiService;
  const base = `${NODE_EXPRESS_API_ROOT}/v1/sftp/op%201`;
  const registry = {
    getExternalPlugin: (profileType: string) =>
      profileType === 'WEBDAV_FILE_EXPLORER' ? {id: 'webdav-file-explorer'} : undefined,
  };

  beforeEach(() => {
    invoke = jasmine.createSpy('invoke').and.callFake(async (channel: string) => {
      if (channel === 'file-explorer.download') {
        return {filename: 'a.txt', mime: 'text/plain', data: btoa('hello')};
      }
      return {cwd: {name: '/', type: 'folder'}, files: []};
    });
    pluginRpc = jasmine.createSpy('pluginRpc').and.callFake(async (request: any) => {
      if (request.channel.startsWith('fe.list.')) {
        return {ok: true, data: [{name: '00_todo', type: 'folder', isFile: false, size: 0}]};
      }
      if (request.channel.startsWith('fe.read.')) {
        return {ok: true, data: btoa('hello')};
      }
      return {ok: true, data: {ok: true}};
    });
    http = {post: jasmine.createSpy('http.post')};
    (window as any).yaet = {isTauri: true};
    (window as any).electronAPI = {invoke, pluginRpc};
    service = new FileSystemApiService(http as never, registry as never);
  });

  afterEach(() => {
    delete (window as any).yaet;
    delete (window as any).electronAPI;
  });

  it('routes read/create/delete/rename/copy/move to file-explorer.op with profile id', async () => {
    await firstValueFrom(service.read(base, '/tmp'));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'read', path: '/tmp',
    });

    await firstValueFrom(service.create(base, '/tmp', 'new.txt', 'file'));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'create', path: '/tmp', name: 'new.txt', type: 'file',
    });

    const items = [{name: 'a.txt', type: 'file', isFile: true, size: 1, dateModified: ''}];
    await firstValueFrom(service.delete(base, '/tmp', items as never));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'delete', path: '/tmp', data: items,
    });

    await firstValueFrom(service.rename(base, '/tmp', 'a.txt', 'b.txt'));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'rename', path: '/tmp', name: 'a.txt', newName: 'b.txt',
    });

    await firstValueFrom(service.copy(base, '/src', '/dst', ['a.txt']));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'copy', path: '/src', targetPath: '/dst', names: ['a.txt'],
    });

    await firstValueFrom(service.move(base, '/src', '/dst', ['a.txt']));
    expect(invoke).toHaveBeenCalledWith('file-explorer.op', {
      id: 'op 1', action: 'move', path: '/src', targetPath: '/dst', names: ['a.txt'],
    });
    expect(http.post).not.toHaveBeenCalled();
  });

  it('downloads and uploads through dedicated Tauri channels', async () => {
    const downloadUrl = `${NODE_EXPRESS_API_ROOT}/v1/scp/download/p1`;
    const blob = await firstValueFrom(service.download(downloadUrl, '/tmp', ['a.txt']));
    expect(invoke).toHaveBeenCalledWith('file-explorer.download', {
      id: 'p1', path: '/tmp', names: ['a.txt'],
    });
    expect(await blob.text()).toBe('hello');

    const uploadUrl = `${NODE_EXPRESS_API_ROOT}/v1/sftp/upload/p1`;
    const file = new File(['payload'], 'up.txt', {type: 'text/plain'});
    await firstValueFrom(service.upload(uploadUrl, '/tmp', file, true));
    expect(invoke).toHaveBeenCalledWith('file-explorer.upload', {
      id: 'p1', path: '/tmp', filename: 'up.txt', dataBase64: btoa('payload'), overwrite: true,
    });
    expect(http.post).not.toHaveBeenCalled();
  });

  it('routes external plugin file explorers (webdav) through plugins.rpc', async () => {
    const url = `${NODE_EXPRESS_API_ROOT}/v1/webdav/tab-1`;
    const listed = await firstValueFrom(service.read(url, '/'));
    expect(pluginRpc).toHaveBeenCalledWith({
      pluginId: 'webdav-file-explorer', kind: 'invoke', channel: 'fe.list.webdav',
      data: {sessionId: 'tab-1', path: '/'},
    });
    expect(listed.files[0].name).toBe('00_todo');
    expect(listed.files[0].type).toBe('folder');

    await firstValueFrom(service.rename(url, '/docs', 'a.md', 'b.md'));
    expect(pluginRpc).toHaveBeenCalledWith({
      pluginId: 'webdav-file-explorer', kind: 'invoke', channel: 'fe.rename.webdav',
      data: {sessionId: 'tab-1', oldPath: '/docs/a.md', newPath: '/docs/b.md'},
    });

    const items = [{name: 'a.md', type: 'file', isFile: true, size: 1, dateModified: ''}];
    await firstValueFrom(service.delete(url, '/docs', items as never));
    expect(pluginRpc).toHaveBeenCalledWith({
      pluginId: 'webdav-file-explorer', kind: 'invoke', channel: 'fe.delete.webdav',
      data: {sessionId: 'tab-1', path: '/docs/a.md'},
    });

    const downloadUrl = `${NODE_EXPRESS_API_ROOT}/v1/webdav/download/tab-1`;
    const blob = await firstValueFrom(service.download(downloadUrl, '/docs', ['a.md']));
    expect(pluginRpc).toHaveBeenCalledWith({
      pluginId: 'webdav-file-explorer', kind: 'invoke', channel: 'fe.read.webdav',
      data: {sessionId: 'tab-1', path: '/docs/a.md'},
    });
    expect(await blob.text()).toBe('hello');

    const uploadUrl = `${NODE_EXPRESS_API_ROOT}/v1/webdav/upload/tab-1`;
    await firstValueFrom(service.upload(uploadUrl, '/docs', new File(['payload'], 'up.md', {type: 'text/plain'})));
    expect(pluginRpc).toHaveBeenCalledWith({
      pluginId: 'webdav-file-explorer', kind: 'invoke', channel: 'fe.write.webdav',
      data: {sessionId: 'tab-1', path: '/docs/up.md', content: btoa('payload')},
    });
    expect(invoke).not.toHaveBeenCalled();
    expect(http.post).not.toHaveBeenCalled();
  });

  it('falls back to the HTTP API when not running inside Tauri', async () => {
    delete (window as any).yaet;
    http.post.and.returnValue(of({files: []}));
    await firstValueFrom(service.read(base, '/tmp'));
    expect(http.post).toHaveBeenCalledWith(base, {
      action: 'read', path: '/tmp', showHiddenItems: true, data: [],
    });
    expect(invoke).not.toHaveBeenCalled();
  });
});

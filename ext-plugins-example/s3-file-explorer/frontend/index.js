/**
 * YAET v2 external plugin frontend: S3 file explorer profile form.
 * Runs inside the sandboxed yaet-plugin:// frame.
 */
class S3ProfileForm extends HTMLElement {
  constructor() {
    super();
    this._form = {};
    this._onChange = null;
  }

  connectedCallback() {
    this.style.cssText = 'display:flex;flex-direction:column;gap:12px;width:100%;box-sizing:border-box;padding-right:4px;flex-shrink:0';

    const inputStyle = 'padding:8px 12px;width:100%;box-sizing:border-box;border:1px solid var(--app-border-color,#444);border-radius:4px;background:transparent;color:var(--app-text-color,#fff);font:inherit;outline:none;transition:border-color .2s';
    const labelStyle = 'display:flex;flex-direction:column;gap:4px;width:100%;box-sizing:border-box';
    const spanStyle = 'font-size:12px;color:var(--app-text-secondary,rgba(255,255,255,.7))';

    this.innerHTML = `
      <label style="${labelStyle}">
        <span style="${spanStyle}">Region</span>
        <input type="text" id="region" placeholder="us-east-1" value="${this._form.region || 'us-east-1'}"
          style="${inputStyle}">
      </label>

      <label style="${labelStyle}">
        <span style="${spanStyle}">Bucket</span>
        <input type="text" id="bucket" placeholder="my-bucket" value="${this._form.bucket || ''}"
          style="${inputStyle}">
      </label>

      <label style="${labelStyle}">
        <span style="${spanStyle}">Endpoint (for S3-compatible services)</span>
        <input type="url" id="endpoint" placeholder="http://localhost:9000" value="${this._form.endpoint || ''}"
          style="${inputStyle}">
      </label>

      <label style="display:flex;flex-direction:row;align-items:center;gap:8px;width:100%;box-sizing:border-box;cursor:pointer">
        <input type="checkbox" id="forcePathStyle" ${this._form.forcePathStyle !== false ? 'checked' : ''}
          style="width:16px;height:16px;accent-color:var(--app-accent-color,#7c4dff);cursor:pointer">
        <span style="font-size:13px;color:var(--app-text-secondary,rgba(255,255,255,.7))">Force Path Style (required for MinIO)</span>
      </label>

      <label style="${labelStyle}">
        <span style="${spanStyle}">Max File Size for Open/Download (MB)</span>
        <input type="number" id="maxFileSize" min="1" max="1000" value="${this._form.maxFileSize || 100}"
          style="${inputStyle}">
      </label>
    `;

    for (const id of ['region', 'bucket', 'endpoint', 'maxFileSize']) {
      const el = this.querySelector('#' + id);
      if (el) el.addEventListener('input', () => this._notifyChange());
    }
    const checkbox = this.querySelector('#forcePathStyle');
    if (checkbox) checkbox.addEventListener('change', () => this._notifyChange());
  }

  _notifyChange() {
    if (this._onChange) this._onChange(this.getForm());
    this.dispatchEvent(new Event('change', { bubbles: true }));
  }

  setForm(form) {
    this._form = form || {};
    for (const id of ['region', 'bucket', 'endpoint', 'maxFileSize']) {
      const el = this.querySelector('#' + id);
      if (el) el.value = this._form[id] ?? (id === 'region' ? 'us-east-1' : id === 'maxFileSize' ? 100 : '');
    }
    const checkbox = this.querySelector('#forcePathStyle');
    if (checkbox) checkbox.checked = this._form.forcePathStyle !== false;
  }

  setProfile(profile) {
    const data = profile?.getProfile?.('S3_FILE_EXPLORER');
    if (data) this.setForm(data);
  }

  getForm() {
    return {
      region: (this.querySelector('#region')?.value || '').trim(),
      bucket: (this.querySelector('#bucket')?.value || '').trim(),
      endpoint: (this.querySelector('#endpoint')?.value || '').trim(),
      forcePathStyle: this.querySelector('#forcePathStyle')?.checked !== false,
      maxFileSize: parseInt(this.querySelector('#maxFileSize')?.value, 10) || 100,
    };
  }
}

if (!customElements.get('s3-profile-form')) {
  customElements.define('s3-profile-form', S3ProfileForm);
}

window.__S3_FILE_EXPLORER_PLUGIN__ = {
  manifest: {
    id: 's3-file-explorer',
    name: 'S3 File Explorer',
    category: 'FILE_EXPLORER',
    profileType: 'S3_FILE_EXPLORER',
    supportedAuthTypes: ['login', 'secret'],
    secretTypes: ['LOGIN_PASSWORD'],
  },
  profileFormElement: 's3-profile-form',
};

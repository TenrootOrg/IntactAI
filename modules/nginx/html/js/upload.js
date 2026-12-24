/**
 * Resumable Upload Component using tus protocol
 *
 * Provides unified upload functionality for:
 * - Velociraptor offline collector import
 * - Timesketch KAPE file upload
 *
 * Features:
 * - Resumable uploads (survives page refresh, connection drops)
 * - Progress tracking with speed calculation
 * - Automatic retry on failure
 * - Drag and drop support
 */

class TusUploader {
    // false sends everything through tus again (the old path, still served).
    static DIRECT = true;

    /**
     * Create a new TusUploader instance
     * @param {Object} options Configuration options
     * @param {string} options.purpose - Upload purpose: 'velociraptor' or 'timesketch'
     * @param {Object} options.metadata - Additional metadata to send with upload
     * @param {Function} options.onProgress - Progress callback: (info) => {}
     * @param {Function} options.onSuccess - Success callback: (upload) => {}
     * @param {Function} options.onError - Error callback: (error) => {}
     * @param {Function} options.onAccepted - The server accepted the upload (tusd gave it an id): () => {}
     */
    constructor(options = {}) {
        this.endpoint = '/api/uploads/';
        this.purpose = options.purpose || 'velociraptor';
        this.metadata = options.metadata || {};
        // Module uploads do work INSIDE the active workspace, so uploading from
        // System is a mistake worth blocking (see the guard in upload()). A case
        // bundle is the exception: it creates its own new workspace, so which one
        // happens to be selected is irrelevant — such callers pass false.
        this.systemGuard = options.systemGuard !== false;
        this.onProgress = options.onProgress || (() => {});
        this.onSuccess = options.onSuccess || (() => {});
        this.onError = options.onError || (() => {});
        // Fired when the upload ends without success or error: the System guard
        // blocked it, or Stop aborted it. Without it callers' busy flags stayed
        // set (memory "Uploading…" button greyed out until a reload).
        this.onCancel = options.onCancel || (() => {});
        // Callers that leave the page once the upload is going wait for this, not
        // for upload() to return: a refused file (wrong type) used to say "Upload
        // started" and switch tabs, leaving the refusal on the page left behind (C-074).
        this.onAccepted = options.onAccepted || (() => {});

        this.currentUpload = null;
        this._startTime = null;
        this._lastBytes = 0;
        this._lastTime = null;
        this._speedHistory = [];
    }

    /**
     * Start or resume an upload
     * @param {File} file The file to upload
     * @returns {Object} tus Upload instance
     */
    upload(file) {
        if (!file) {
            this.onError(new Error('No file is selected'));
            return null;
        }

        // Check if tus library is loaded
        if (typeof tus === 'undefined' && this.purpose === 'upgrade_package') {
            this.onError(new Error('The tus library is not available. Include tus-js-client before upload.js'));
            return null;
        }

        // PROACTIVE System-workspace guard. tus uploads (velociraptor offline
        // collector, timesketch import) are MODULE work: the backend creates the
        // run server-side AFTER the upload completes, so when the active workspace
        // is System it rejects the run with a 409 the browser never sees — the
        // import just silently does nothing. Block up front with a clear alert,
        // BEFORE wasting time uploading a (possibly large) collection ZIP.
        if (this.systemGuard && window.ActiveCase && window.ActiveCase.blockIfSystem) {
            window.ActiveCase.blockIfSystem(
                'You can import only into an investigation case, not into System. ' +
                'Select or create an investigation case first. Then import again.'
            ).then((blocked) => { if (blocked) this.onCancel(); else this._beginUpload(file); });
            return null;
        }
        this._beginUpload(file);
        return null;
    }

    /** Start the actual tus upload (after the System-workspace guard passes). */
    _beginUpload(file) {
        this._startTime = Date.now();
        this._lastTime = this._startTime;
        this._lastBytes = 0;
        this._speedHistory = [];

        const uploadMetadata = {
            filename: file.name,
            filetype: file.type || 'application/zip',
            purpose: this.purpose,
            // Tag the upload to the browser's active workspace. tus uses its own
            // XHR (bypassing the window.fetch X-Case-Id hook), so the case must
            // ride in the upload metadata for the tusd hook to tag the run.
            case_id: (window.ActiveCase && window.ActiveCase.get && window.ActiveCase.get()) || '',
            // Same for the Velociraptor org: the tusd hook is not a browser
            // request, so an offline-collection import lands in this org.
            velo_org: (window.VeloOrg && window.VeloOrg.get()) || 'root',
            ...this.metadata
        };

        console.log('[TusUploader] Starting upload:', file.name);
        console.log('[TusUploader] Metadata:', uploadMetadata);

        // One request, any size (routes/upload_routes.py upload_direct). Chunks had to
        // be matched up and resumed, and a resume could pick another purpose's
        // finished upload (2026-12-15). The upgrade package keeps tus (stores/settings.js
        // sends it itself; it is part of the general upgrade path).
        if (TusUploader.DIRECT && this.purpose !== 'upgrade_package') return this._sendDirect(file, uploadMetadata);

        const upload = new tus.Upload(file, {
            endpoint: this.endpoint,
            retryDelays: [0, 1000, 3000, 5000, 10000],
            // 32 MB, not 5. tus sends one PATCH per chunk, serialized, and
            // nginx fires an auth_request subrequest into Flask for every one
            // of them. Measured on a 5.5 GB upload: 1109 chunks at ~95 ms
            // each, of which only ~40 ms was transfer -- ~60 s of the 105 s
            // total went on per-request overhead. 32 MB cuts the request count
            // 6x while keeping resume granularity sane (a broken upload
            // restarts at most 32 MB, not the whole file).
            chunkSize: 32 * 1024 * 1024,
            metadata: uploadMetadata,
            // Resume only an upload of the same file FOR THE SAME PURPOSE, and forget
            // it once finished. tus's default fingerprint is the file alone, so a hunt
            // zip first sent as a Velociraptor collection (refused: "a hunt download,
            // add it under External data") was "resumed" by External data as already
            // done, and the server refused that upload id every time (2026-12-15).
            fingerprint: (f, opts) => Promise.resolve(['tus-intact', this.purpose, f.name, f.type,
                                                         f.size, f.lastModified, opts.endpoint].join('-')),
            removeFingerprintOnSuccess: true,

            onError: (error) => {
                if (this._registeredId) TusUploader._active.delete(this._registeredId);
                console.error('[TusUploader] Upload error:', error);
                // The server's own words ("Memory images must be one of: .raw, ..."),
                // not tus's "unexpected response while creating upload, ... url: ...".
                const res = error && error.originalResponse;
                let body = res && res.getBody ? String(res.getBody() || '').trim() : '';
                try { body = JSON.parse(body).error || body; } catch (e) { /* plain text */ }
                if (body && res.getStatus() >= 400 && res.getStatus() < 500 && body.length < 500 && !body.startsWith('<')) {
                    try { error.message = body; } catch (e) { /* read-only: keep tus's */ }
                }
                this.onError(error);
            },

            // Register as soon as tusd assigns the id, not on the first progress
            // event: a Stop in the gap between the POST and the first chunk
            // otherwise found nothing to abort.
            onUploadUrlAvailable: () => {
                this._registerActive(upload);
                // Case work filed in Default: say so (D-051), like a fetch launch.
                if (this.systemGuard && window.ActiveCase && window.ActiveCase.warnIfDefault) window.ActiveCase.warnIfDefault();
                this.onAccepted();
            },

            onProgress: (bytesUploaded, bytesTotal) => {
                // Register by tus upload id the first time the server has
                // assigned one, so the Workflows Stop button can reach an
                // upload that is still streaming. Without it "Stop" only marks
                // the ROW cancelled: the browser keeps sending chunks, the hook
                // fires minutes later and the backend stages gigabytes for a
                // run that is already over. abort() existed all along and
                // nothing ever called it.
                this._registerActive(upload);
                const percentage = ((bytesUploaded / bytesTotal) * 100).toFixed(1);
                const speed = this._calculateSpeed(bytesUploaded);
                const eta = this._calculateETA(bytesUploaded, bytesTotal, speed);

                this.onProgress({
                    bytesUploaded,
                    bytesTotal,
                    percentage: parseFloat(percentage),
                    speed,
                    speedFormatted: this._formatSpeed(speed),
                    eta,
                    etaFormatted: this._formatETA(eta)
                });
            },

            onSuccess: () => {
                if (this._registeredId) TusUploader._active.delete(this._registeredId);
                console.log('[TusUploader] Upload complete:', upload.url);
                this.onSuccess(upload);
            },

            onShouldRetry: (err, retryAttempt, options) => {
                console.log(`[TusUploader] Retry attempt ${retryAttempt}:`, err.message);
                // Never retry an auth failure. nginx gates /api/uploads/ with
                // auth_request, so once the session expires EVERY subsequent
                // PATCH is a 401 — retrying just spins until the retry budget
                // runs out and reports a misleading network error. onAfterResponse
                // redirects to the login page instead.
                const status = err && err.originalResponse && err.originalResponse.getStatus
                    ? err.originalResponse.getStatus() : 0;
                if (status === 401 || status === 403) return false;
                // A refusal (400 wrong file type, 413 too big, ...) answers the same
                // every time: retrying it 5 times kept the operator waiting ~19 s for
                // the error and the Upload button disabled meanwhile (C-071, C-072).
                // 409/423 are tus's own "try again" answers (tus-js-client's default).
                if (status >= 400 && status < 500 && status !== 409 && status !== 423) return false;
                // Retry on network errors and 5xx
                return true;
            },

            onAfterResponse: (req, res) => {
                // Log response for debugging
                const status = res.getStatus();
                if (status >= 400) {
                    console.error(`[TusUploader] Server error: ${status}`);
                }
                // tus uses XMLHttpRequest, so it never passes through the
                // window.fetch 401 hook in js/active-case.js. nginx gates
                // /api/uploads/ with auth_request, so an expired session turns
                // every PATCH into a 302 to the login page — which onShouldRetry
                // above would happily retry forever. Bounce to the login page
                // instead of spinning.
                if (status === 401 || status === 403) {
                    console.error('[TusUploader] Session expired mid-upload — redirecting to login');
                    try { location.replace('/login.html?reason=expired'); }
                    catch (e) { location.href = '/login.html?reason=expired'; }
                }
            }
        });

        // Check for previous uploads to resume
        upload.findPreviousUploads().then((previousUploads) => {
            if (previousUploads.length > 0) {
                const prev = previousUploads[0];
                console.log('[TusUploader] Found previous upload, resuming from:', prev.uploadUrl);
                upload.resumeFromPreviousUpload(prev);
            }
            upload.start();
        }).catch((err) => {
            console.log('[TusUploader] No previous uploads found, starting fresh');
            upload.start();
        });

        this.currentUpload = upload;
        return upload;
    }

    /** Send `file` as the body of one request; same callbacks as the tus path. */
    _sendDirect(file, meta) {
        const id = Array.from(crypto.getRandomValues(new Uint8Array(16)),
                              b => b.toString(16).padStart(2, '0')).join('');
        const xhr = new XMLHttpRequest();
        this._xhr = xhr;
        this._registeredId = id;                  // Stop (abortUpload) works from the first byte
        TusUploader._active.set(id, this);
        const done = () => TusUploader._active.delete(id);
        xhr.open('POST', '/api/upload-direct');
        xhr.setRequestHeader('X-Upload-Id', id);
        xhr.setRequestHeader('X-Upload-Meta', btoa(unescape(encodeURIComponent(JSON.stringify(meta)))));
        xhr.setRequestHeader('Content-Type', 'application/octet-stream');
        xhr.upload.onprogress = (e) => {
            if (!e.lengthComputable) return;
            const speed = this._calculateSpeed(e.loaded);
            const eta = this._calculateETA(e.loaded, e.total, speed);
            this.onProgress({
                bytesUploaded: e.loaded, bytesTotal: e.total,
                percentage: parseFloat(((e.loaded / e.total) * 100).toFixed(1)),
                speed, speedFormatted: this._formatSpeed(speed), eta, etaFormatted: this._formatETA(eta)
            });
        };
        xhr.onload = () => {
            done();
            let d = {};
            try { d = JSON.parse(xhr.responseText || '{}'); } catch (e) { /* not JSON */ }
            if (xhr.status >= 200 && xhr.status < 300) {
                console.log('[TusUploader] Upload complete:', d.url);
                this.onSuccess({ url: d.url || ('/api/upload-direct/' + id), id });
            } else if (xhr.status === 401) {
                console.error('[TusUploader] Session expired mid-upload — redirecting to login');
                try { location.replace('/login.html?reason=expired'); }
                catch (e) { location.href = '/login.html?reason=expired'; }
            } else {
                this.onError(new Error(d.error || d.message || ('Upload failed (HTTP ' + xhr.status + ')')));
            }
        };
        xhr.onerror = () => {
            done();
            this.onError(new Error('The connection stopped during the upload. Upload the file again.'));
        };
        xhr.onabort = () => done();
        // Ask first, with no body: a refusal (wrong file type, no disk space, closed
        // case) answered while GBs are being sent arrives as a dropped connection.
        const hdrs = { 'X-Upload-Id': id, 'X-Upload-Meta': btoa(unescape(encodeURIComponent(JSON.stringify(meta)))),
                       'X-Upload-Check': '1', 'X-Upload-Size': String(file.size) };
        fetch('/api/upload-direct', { method: 'POST', headers: hdrs, credentials: 'same-origin' })
            .then(r => r.json().catch(() => ({})).then(d => ({ r, d })))
            .then(({ r, d }) => {
                if (r.ok) {
                    xhr.send(file);
                    // Only now: the server said yes (C-074, callers left the page before).
                    if (this.systemGuard && window.ActiveCase && window.ActiveCase.warnIfDefault) window.ActiveCase.warnIfDefault();
                    this.onAccepted();
                    return;
                }
                done();
                this.onError(new Error(d.error || d.message || ('Intact refused the upload (HTTP ' + r.status + ')')));
            })
            .catch(() => { done(); this.onError(new Error('No connection to the Intact server. Try again.')); });
        return xhr;
    }

    /** Remember this upload under the id tusd assigned it. */
    _registerActive(upload) {
        if (this._registeredId) return;
        const id = String(upload.url || '').split('/').filter(Boolean).pop();
        if (!id) return;
        this._registeredId = id;
        TusUploader._active.set(id, this);
    }

    /** Stop an upload that is still streaming, by its tus upload id. */
    static abortUpload(uploadId) {
        const up = uploadId && TusUploader._active.get(uploadId);
        if (!up) return false;
        up.abort();
        TusUploader._active.delete(uploadId);
        console.log('[TusUploader] aborted upload', uploadId);
        return true;
    }

    /**
     * Abort the current upload
     */
    abort() {
        if (this._xhr) {                          // one-shot: the server drops the partial file
            console.log('[TusUploader] Aborting upload');
            try { this._xhr.abort(); } catch (e) { /* already over */ }
            this._xhr = null;
            this.onCancel();
            return;
        }
        if (this.currentUpload) {
            console.log('[TusUploader] Aborting upload');
            // true = also DELETE the upload on the server, which fires tusd's
            // post-terminate hook and reclaims the partial file. Without it the
            // bytes already sent sit on the upload volume for ever.
            try { this.currentUpload.abort(true); }
            catch (e) { this.currentUpload.abort(); }
            this.currentUpload = null;
            this.onCancel();
        }
    }

    /**
     * Calculate upload speed in bytes per second
     */
    _calculateSpeed(bytesUploaded) {
        const now = Date.now();
        const timeDiff = (now - this._lastTime) / 1000; // seconds

        if (timeDiff < 0.5) {
            // Return last known speed if time diff too small
            return this._speedHistory.length > 0
                ? this._speedHistory[this._speedHistory.length - 1]
                : 0;
        }

        const bytesDiff = bytesUploaded - this._lastBytes;
        const speed = bytesDiff / timeDiff;

        // Keep rolling average of last 5 speed samples
        this._speedHistory.push(speed);
        if (this._speedHistory.length > 5) {
            this._speedHistory.shift();
        }

        this._lastBytes = bytesUploaded;
        this._lastTime = now;

        // Return average speed
        const avgSpeed = this._speedHistory.reduce((a, b) => a + b, 0) / this._speedHistory.length;
        return Math.max(0, avgSpeed);
    }

    /**
     * Calculate estimated time remaining in seconds
     */
    _calculateETA(bytesUploaded, bytesTotal, speed) {
        if (speed <= 0) return Infinity;
        const remaining = bytesTotal - bytesUploaded;
        return remaining / speed;
    }

    /**
     * Format speed for display
     */
    _formatSpeed(bytesPerSecond) {
        if (bytesPerSecond < 1024) {
            return `${bytesPerSecond.toFixed(0)} B/s`;
        } else if (bytesPerSecond < 1024 * 1024) {
            return `${(bytesPerSecond / 1024).toFixed(1)} KB/s`;
        } else {
            return `${(bytesPerSecond / 1024 / 1024).toFixed(1)} MB/s`;
        }
    }

    /**
     * Format ETA for display
     */
    _formatETA(seconds) {
        if (!isFinite(seconds) || seconds < 0) {
            return 'unknown time';
        }

        if (seconds < 60) {
            return `${Math.ceil(seconds)}s`;
        } else if (seconds < 3600) {
            const mins = Math.floor(seconds / 60);
            const secs = Math.ceil(seconds % 60);
            return `${mins}m ${secs}s`;
        } else {
            const hours = Math.floor(seconds / 3600);
            const mins = Math.floor((seconds % 3600) / 60);
            return `${hours}h ${mins}m`;
        }
    }
}

/**
 * Format bytes for display
 * @param {number} bytes Number of bytes
 * @returns {string} Formatted string (e.g., "1.5 MB")
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Initialize a drag-and-drop zone
 * @param {string} dropzoneId ID of the dropzone element
 * @param {string} fileInputId ID of the hidden file input
 * @param {Function} onFileSelected Callback when file is selected: (file) => {}
 */
function initDropzone(dropzoneId, fileInputId, onFileSelected) {
    const dropzone = document.getElementById(dropzoneId);
    const fileInput = document.getElementById(fileInputId);

    if (!dropzone || !fileInput) {
        console.error('[Dropzone] Elements not found:', dropzoneId, fileInputId);
        return;
    }

    // Click to browse
    dropzone.addEventListener('click', () => fileInput.click());

    // Drag events
    dropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add('border-purple-500', 'bg-purple-500/10');
    });

    dropzone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-purple-500', 'bg-purple-500/10');
    });

    dropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-purple-500', 'bg-purple-500/10');

        const files = e.dataTransfer.files;
        if (files.length > 0) {
            fileInput.files = files;
            if (onFileSelected) {
                onFileSelected(files[0]);
            }
        }
    });

    // File input change
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length > 0) {
            if (onFileSelected) {
                onFileSelected(e.target.files[0]);
            }
        }
    });
}

// Export for use in other modules
TusUploader._active = new Map();
window.TusUploader = TusUploader;
window.formatBytes = formatBytes;
window.initDropzone = initDropzone;

/* One question window, one message box and one way to show a form error, for the
 * dashboard and for the Case Analysis frame. The browser's own confirm() and
 * alert() cannot name the action on the button, and alert() does not say which
 * field is wrong.
 *
 *   if (!await uiAsk('Delete the schedule "Weekly"?\n\nYou cannot get it back.', { ok: 'Delete', danger: true })) return;
 *   uiNotice('The schedule was saved.');                    // goes away after 4 s
 *   uiNotice('Intact could not save the schedule.', 'error'); // stays until Close
 *   uiFieldError(nameInput, 'Enter a name for the schedule.'); // red, below the field, with the focus
 *   uiFormError(formOrButtonRow, 'Intact could not save ...'); // red, above the buttons
 *   uiClearErrors(form);
 */
(function () {
  const css = `
.ui-ask{background:#111827;color:#e5e7eb;border:1px solid #4b5563;border-radius:8px;padding:20px;width:min(460px,calc(100vw - 32px));font-size:14px;line-height:1.5}
.ui-ask::backdrop{background:rgba(0,0,0,.6)}
.ui-ask h2{font-size:16px;font-weight:600;color:#fff;margin:0 0 8px;overflow-wrap:anywhere}
.ui-ask p{margin:0 0 8px;white-space:pre-line;overflow-wrap:anywhere}
.ui-ask div{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}
.ui-ask button{border:1px solid #4b5563;background:#374151;color:#e5e7eb;border-radius:6px;padding:8px 14px;font-size:14px;cursor:pointer}
.ui-ask button.ui-ok{background:#2563eb;border-color:#2563eb;color:#fff}
.ui-ask button.ui-danger{background:#dc2626;border-color:#dc2626;color:#fff}
.ui-ask button:focus-visible{outline:2px solid #93c5fd;outline-offset:2px}
#ui-notices{position:fixed;top:16px;right:16px;z-index:300;display:flex;flex-direction:column;gap:8px;width:min(420px,calc(100vw - 32px));border:0;padding:0;margin:0;background:none;inset:16px 16px auto auto;overflow:visible}
.ui-notice{display:flex;align-items:flex-start;gap:12px;background:#111827;color:#e5e7eb;border:1px solid #4b5563;border-radius:8px;padding:12px 14px;font-size:14px;line-height:1.45;box-shadow:0 8px 24px rgba(0,0,0,.4)}
.ui-notice span{flex:1;white-space:pre-line;overflow-wrap:anywhere}
.ui-notice.error{border-color:#ef4444}.ui-notice.warning{border-color:#eab308}.ui-notice.success{border-color:#22c55e}
.ui-notice button{background:none;border:0;color:#9ca3af;font-size:13px;cursor:pointer;padding:0}.ui-notice button:hover{color:#fff}
.ui-error{color:#f87171;font-size:13px;line-height:1.4;margin:4px 0 0;white-space:pre-line;overflow-wrap:anywhere}`;
  function style() {
    if (document.getElementById('ui-dialogs-css')) return;
    const s = document.createElement('style'); s.id = 'ui-dialogs-css'; s.textContent = css; document.head.appendChild(s);
  }
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };

  /** A question. The first line is the title, the rest explains it. Resolves to true or false. */
  window.uiAsk = function (text, opts) {
    const o = opts || {}, parts = String(text).split(/\n\n?/), full = String(text);
    // No <dialog> (an old browser, or a test without one): the browser's own window.
    if (typeof HTMLDialogElement === 'undefined' || !HTMLDialogElement.prototype.showModal) return Promise.resolve(window.confirm(full));
    style();
    return new Promise(done => {
      const d = el('dialog', 'ui-ask'); d.setAttribute('aria-labelledby', 'ui-ask-title');
      const h = el('h2', '', parts[0]); h.id = 'ui-ask-title'; d.appendChild(h);
      const rest = full.slice(parts[0].length).trim(); if (rest) d.appendChild(el('p', '', rest));
      const row = el('div'), no = el('button', '', o.cancel || 'Cancel'), ok = el('button', o.danger ? 'ui-danger' : 'ui-ok', o.ok || 'OK');
      no.type = ok.type = 'button'; row.append(no, ok); d.appendChild(row);
      let answer = false;
      no.onclick = () => d.close(); ok.onclick = () => { answer = true; d.close(); };
      // Escape closes this window, not the form below it. On the window, before the page's own
      // listeners: after a click on the text, the key press does not start inside the dialog.
      const esc = e => { if (e.key === 'Escape') e.stopPropagation(); };
      window.addEventListener('keydown', esc, true);
      d.addEventListener('keydown', e => e.stopPropagation());
      d.addEventListener('close', () => { window.removeEventListener('keydown', esc, true); d.remove(); done(answer); });
      document.body.appendChild(d);
      // After this event: a question that Escape asks for ("Close the form?") was
      // closed again by the browser with the same key press.
      setTimeout(() => {
        d.showModal();
        (o.danger ? no : ok).focus();                              // Enter does not delete
      }, 0);
    });
  };

  /** A message at the top right. An error stays until the user closes it. */
  window.uiNotice = function (text, type) {
    if (!text) return;
    style();
    const kind = type || 'success';
    let box = document.getElementById('ui-notices');
    if (!box) { box = el('div'); box.id = 'ui-notices'; box.setAttribute('role', 'status'); box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
    // The same message again replaces the old one: a poll that fails must not fill the screen.
    [...box.children].filter(n => n.dataset.text === String(text)).forEach(n => n.remove());
    const n = el('div', 'ui-notice ' + kind); n.dataset.text = String(text);
    if (kind === 'error') n.setAttribute('role', 'alert');
    const x = el('button', '', 'Close'); x.type = 'button'; x.onclick = () => n.remove();
    n.append(el('span', '', String(text)), x); box.appendChild(n);
    // In the top layer, above an open question window or form.
    if (box.showPopover) { box.popover = 'manual'; try { if (box.matches(':popover-open')) box.hidePopover(); box.showPopover(); } catch (e) { /* not in the page */ } }
    if (kind !== 'error') setTimeout(() => n.remove(), kind === 'warning' ? 8000 : 4000);
    return n;
  };
  window.addEventListener('show-toast', e => {
    const t = e.detail || {}; window.uiNotice([t.title, t.message].filter(Boolean).join('\n'), t.type);
  });

  let seq = 0;
  function put(place, text) { style(); const p = el('p', 'ui-error', text); p.setAttribute('role', 'alert'); place(p); return p; }
  /** The error of one field: below it, with the focus on the field. Typing in the field removes it. */
  window.uiFieldError = function (field, text) {
    if (!field) return window.uiNotice(text, 'error');
    if (field._uiError) field._uiError.remove();
    const p = field._uiError = put(n => field.insertAdjacentElement('afterend', n), text);
    p.id = 'ui-error-' + (++seq); field.setAttribute('aria-invalid', 'true'); field.setAttribute('aria-describedby', p.id);
    const clear = () => { p.remove(); field.removeAttribute('aria-invalid'); field.removeAttribute('aria-describedby'); field.removeEventListener('input', clear); field.removeEventListener('change', clear); };
    field.addEventListener('input', clear); field.addEventListener('change', clear);
    if (field.scrollIntoView) field.scrollIntoView({ block: 'nearest' });
    if (field.focus) field.focus();
    return p;
  };
  /** The error of a full form (the server refused it): directly above its button row. */
  window.uiFormError = function (row, text) {
    if (!row) return window.uiNotice(text, 'error');
    if (row._uiError) row._uiError.remove();
    const p = row._uiError = put(n => row.insertAdjacentElement('beforebegin', n), text);
    if (p.scrollIntoView) p.scrollIntoView({ block: 'nearest' });
    return p;
  };
  window.uiClearErrors = function (root) { (root || document).querySelectorAll('.ui-error').forEach(n => n.remove()); };
})();

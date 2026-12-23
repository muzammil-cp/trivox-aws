// Install before page scripts so forms, fetch and upload XHR share CSRF handling.
(() => {
  const token = document.querySelector('meta[name="csrf-token"]').content;
  const sameOrigin = url => new URL(url, location.href).origin === location.origin;
  const unsafe = method => !['GET', 'HEAD', 'OPTIONS'].includes((method || 'GET').toUpperCase());
  const originalFetch = window.fetch;
  window.fetch = (input, options = {}) => {
    const url = input instanceof Request ? input.url : input;
    const method = options.method || (input instanceof Request ? input.method : 'GET');
    if (sameOrigin(url) && unsafe(method)) {
      options = {...options, headers: new Headers(options.headers || (input instanceof Request ? input.headers : undefined))};
      options.headers.set('X-CSRF-Token', token);
    }
    return originalFetch(input, options);
  };
  const originalOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    originalOpen.call(this, method, url, ...rest);
    if (sameOrigin(url) && unsafe(method)) this.setRequestHeader('X-CSRF-Token', token);
  };
  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('form[method="POST"],form[method="post"]').forEach(form => {
      if (form.elements.namedItem('csrf_token')) return;
      const field = document.createElement('input');
      field.type = 'hidden'; field.name = 'csrf_token'; field.value = token;
      form.appendChild(field);
    });
  });
  document.addEventListener('click', event => {
    const link = event.target.closest('a[href]');
    if (!link || event.defaultPrevented || !sameOrigin(link.href)) return;
    const p = new URL(link.href).pathname;
    if (!/^\/(logout$|admin\/(delete_user|stop_user|start_user|restart_user|toggle_suspend)\/|admin\/server\/\d+\/(start|stop|restart|delete)$)/.test(p)) return;
    event.preventDefault();
    const form = document.createElement('form'); form.method = 'POST'; form.action = link.href;
    const field = document.createElement('input'); field.type = 'hidden'; field.name = 'csrf_token'; field.value = token;
    form.appendChild(field); document.body.appendChild(form); form.submit();
  });
})();

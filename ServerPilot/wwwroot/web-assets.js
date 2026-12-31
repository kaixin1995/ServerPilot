// Load large, locally hosted libraries only in the views that actually need them.
window.SPAssets = (() => {
  const pending = new Map();
  function load(path, stylesheet = false) {
    if (pending.has(path)) return pending.get(path);
    const task = new Promise((resolve, reject) => {
      const element = document.createElement(stylesheet ? 'link' : 'script');
      if (stylesheet) { element.rel = 'stylesheet'; element.href = path; }
      else element.src = path;
      element.onload = () => resolve();
      element.onerror = () => {
        element.remove();
        pending.delete(path);
        reject(new Error('组件加载失败，请重试。'));
      };
      document.head.append(element);
    });
    pending.set(path, task);
    return task;
  }
  return {
    terminal: () => Promise.all([
      load('/vendor/xterm.css', true),
      load('/vendor/xterm.js'),
      load('/vendor/addon-fit.js'),
      load('/vendor/addon-search.js'),
      load('/vendor/addon-unicode11.js'),
      load('/vendor/addon-web-links.js')
    ]),
    editor: () => load('/vendor/codemirror-lite.js')
  };
})();

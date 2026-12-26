/* strayagent: hides values that look like passwords and tokens in command lines until you ask to see them.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const DOTS = '••••••';
  const RULES = [
    [/(\b[\w-]*(?:token|secret|passw(?:or)?d|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w-]*["']?\s*[=:]\s*["']?)([^\s"'&;|]{4,})/gi, '$1' + DOTS],
    [/(--?(?:password|passwd|token|secret|api-key|access-token)[= ]["']?)([^\s"']{4,})/gi, '$1' + DOTS],
    [/(\b(?:bearer|basic|token)\s+)([\w.~+\/=-]{8,})/gi, '$1' + DOTS],
    [/(:\/\/[^\s:@\/]*:)([^\s@\/]+)(@)/g, '$1' + DOTS + '$3'],
    [/\b(?:sk-[\w-]{8,}|gh[pousr]_\w{8,}|github_pat_\w{8,}|glpat-[\w-]{8,}|xox[abeprs]-[\w-]{8,}|npm_\w{16,}|(?:AKIA|ASIA)[A-Z0-9]{12,}|AIza[\w-]{20,}|eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]+)?)/g, DOTS],
    [/\b(?=[A-Za-z0-9+\/_-]*\d)(?=[A-Za-z0-9+\/_-]*[A-Za-z])[A-Za-z0-9+_-]{36,}={0,2}/g, DOTS],
  ];
  function mask(text) {
    let s = String(text == null ? '' : text);
    for (const [re, to] of RULES) s = s.replace(re, to);
    return s;
  }
  const api = { mask, DOTS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayMask = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);

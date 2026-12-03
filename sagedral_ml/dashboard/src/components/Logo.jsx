import React from 'react';

/**
 * SAGEDRAL-ML mark: a shield with a geometric "S" cut through it.
 * ``fill`` colours the shield, ``stroke`` the letter. Defaults are theme
 * tokens: the shield follows ``currentColor`` and the letter is cut in the
 * chrome colour so the mark sits on the dark navigation in both themes.
 */
export function LogoMark({ className = 'w-7 h-7', fill = 'currentColor', stroke = 'rgb(var(--chrome))' }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true" focusable="false">
      <path d="M16 2.5 27 6.6V15c0 7-4.9 12.4-11 14.5C9.9 27.4 5 22 5 15V6.6L16 2.5Z" fill={fill} />
      <path
        d="M20.6 11.2C19.6 9.8 18.1 9.1 16.1 9.1c-2.6 0-4.1 1.3-4.1 3.1 0 4.1 8.6 2.4 8.6 6.8 0 2-1.9 3.6-4.5 3.6-2.2 0-3.8-.9-4.7-2.4"
        fill="none"
        stroke={stroke}
        strokeWidth="2.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

export default LogoMark;

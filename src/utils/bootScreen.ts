/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

let bootDismissed = false;

export function updateBootScreen(statusText: string, progressFraction: number): void {
  if (bootDismissed || typeof document === 'undefined') return;
  const screen = document.getElementById('tf-boot-screen');
  if (!screen) return;

  const clamped = Math.max(0.05, Math.min(1, progressFraction));
  screen.classList.add('tf-boot-active');

  const statusEl = document.getElementById('tf-boot-status');
  if (statusEl) {
    statusEl.textContent = statusText;
  }

  const pctEl = document.getElementById('tf-boot-pct');
  if (pctEl) {
    pctEl.textContent = `${Math.round(clamped * 100)}%`;
  }

  const barEl = document.getElementById('tf-boot-bar');
  if (barEl) {
    barEl.style.transform = `scaleX(${clamped})`;
  }
}

export function dismissBootScreen(): void {
  if (bootDismissed || typeof document === 'undefined') return;
  bootDismissed = true;

  const screen = document.getElementById('tf-boot-screen');
  if (!screen) return;

  screen.classList.add('tf-boot-active');
  const statusEl = document.getElementById('tf-boot-status');
  if (statusEl) {
    statusEl.textContent = 'Workspace ready';
  }
  const pctEl = document.getElementById('tf-boot-pct');
  if (pctEl) {
    pctEl.textContent = '100%';
  }
  const barEl = document.getElementById('tf-boot-bar');
  if (barEl) {
    barEl.style.transform = 'scaleX(1)';
  }

  const startFade = () => {
    screen.classList.add('tf-boot-closing');
    const removeEl = () => {
      if (screen.parentNode) {
        screen.parentNode.removeChild(screen);
      }
    };
    screen.addEventListener('transitionend', removeEl, { once: true });
    window.setTimeout(removeEl, 360);
  };

  window.requestAnimationFrame(() => {
    window.setTimeout(startFade, 120);
  });
}

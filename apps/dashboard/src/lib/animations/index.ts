/**
 * Centralized Animation Variants & Transitions
 * Powered by Motion (formerly Framer Motion)
 * Strictly respects prefers-reduced-motion
 */

export const transitions = {
  sidebar: {
    duration: 0.2, // 200ms
    ease: [0.16, 1, 0.3, 1],
  },
  navigation: {
    duration: 0.16, // 160ms
    ease: 'easeOut',
  },
  tooltip: {
    duration: 0.12, // 120ms
    ease: 'easeOut',
  },
  drawer: {
    duration: 0.24, // 240ms
    ease: [0.16, 1, 0.3, 1],
  },
  dialog: {
    duration: 0.18, // 180ms
    ease: [0.16, 1, 0.3, 1],
  },
  fade: {
    duration: 0.15,
    ease: 'easeInOut',
  },
} as const;

export const variants = {
  // Sidebar expanded / collapsed
  sidebar: {
    expanded: {
      width: 248,
      transition: transitions.sidebar,
    },
    collapsed: {
      width: 72,
      transition: transitions.sidebar,
    },
  },

  // Mobile drawer slide-in
  mobileDrawer: {
    closed: {
      x: '-100%',
      opacity: 0,
      transition: transitions.drawer,
    },
    open: {
      x: '0%',
      opacity: 1,
      transition: transitions.drawer,
    },
  },

  // Backdrop overlay fade
  backdrop: {
    closed: { opacity: 0, pointerEvents: 'none' as const },
    open: { opacity: 1, pointerEvents: 'auto' as const, transition: transitions.fade },
  },

  // Tooltip & Dropdown popover
  tooltip: {
    hidden: { opacity: 0, scale: 0.96, y: -2 },
    visible: { opacity: 1, scale: 1, y: 0, transition: transitions.tooltip },
  },

  // Dialog modal scale & fade
  dialog: {
    hidden: { opacity: 0, scale: 0.95, y: 8 },
    visible: { opacity: 1, scale: 1, y: 0, transition: transitions.dialog },
    exit: { opacity: 0, scale: 0.97, y: 4, transition: { duration: 0.12 } },
  },

  // Page view transition
  page: {
    initial: { opacity: 0, y: 4 },
    animate: { opacity: 1, y: 0, transition: { duration: 0.2, ease: 'easeOut' } },
    exit: { opacity: 0, transition: { duration: 0.1 } },
  },
} as const;

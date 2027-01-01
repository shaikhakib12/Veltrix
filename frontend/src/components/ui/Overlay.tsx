import { useEffect, useRef, type ReactNode } from 'react';

// Native modal dialogs contain keyboard focus and restore it to the opener.
export function Overlay({ label, onClose, children, drawer = false }: {
  label: string;
  onClose: () => void;
  children: ReactNode;
  drawer?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current!;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    element.showModal();
    return () => {
      element.close();
      document.body.style.overflow = overflow;
    };
  }, []);

  return (
    <dialog ref={dialog} aria-label={label} onCancel={onClose}
      onKeyDown={event => {
        if (event.key === 'Escape') {
          event.preventDefault();
          onClose();
        }
      }}
      onClick={event => { if (event.target === event.currentTarget) onClose(); }}
      className={drawer
        ? 'fixed inset-y-0 left-auto right-0 m-0 h-dvh max-h-none w-full max-w-xl overflow-hidden border-l border-slate-800 bg-veltrix-card p-0 text-slate-300 shadow-2xl backdrop:bg-black/60'
        : 'm-auto max-h-[94dvh] w-[calc(100%-2rem)] max-w-xl overflow-y-auto bg-transparent p-0 text-slate-300 backdrop:bg-black/70'}>
      {children}
    </dialog>
  );
}

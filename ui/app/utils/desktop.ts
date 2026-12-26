// Two clients behind one face: RDP in WebAssembly and VNC. Both draw into the
// box they are given, and neither ever sees a credential.

export interface DesktopHooks {
  onOpen: () => void
  onClose: (why: string) => void
  onText?: (text: string) => void
}
export interface DesktopLink {
  close: () => void
  type: (text: string) => void // text from a phone's keyboard
  press: (keys: string[]) => void // key names, held together
  paste: (text: string) => void
  input: (on: boolean) => void
}

// Scan codes of a PC keyboard, by the browser's name of the physical key.
const scan: Record<string, number> = {}
const rows: [number, string][] = [
  [0x01, 'Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal'],
  [0x56, 'IntlBackslash F11 F12'], [0xe047, 'Home ArrowUp PageUp'], [0xe04f, 'End ArrowDown PageDown Insert Delete'], [0xe05b, 'MetaLeft MetaRight ContextMenu']
]
for (const [at, keys] of rows) keys.split(' ').forEach((k, i) => { scan[k] = at + i })
Object.assign(scan, { NumpadEnter: 0xe01c, ControlRight: 0xe01d, NumpadDivide: 0xe035, PrintScreen: 0xe037, AltRight: 0xe038, ArrowLeft: 0xe04b, ArrowRight: 0xe04d })

type Rdp = typeof import('@devolutions/iron-remote-desktop-rdp')
let rdp: Promise<Rdp> | undefined
const loadRdp = () => rdp ||= import('@devolutions/iron-remote-desktop-rdp').then(async (m) => { await m.init('WARN'); return m })

export async function openRdp(box: HTMLElement, url: string, protocols: string[], h: DesktopHooks): Promise<DesktopLink> {
  const m = await loadRdp()
  const B = m.Backend, ev = B.DeviceEvent
  const canvas = document.createElement('canvas')
  canvas.tabIndex = 0
  canvas.setAttribute('aria-label', 'Remote desktop')
  canvas.className = 'block max-w-full max-h-full object-contain outline-none touch-none'
  box.replaceChildren(canvas)
  // The size is agreed once at the start, the picture is scaled to the page after that.
  const w = Math.min(2560, Math.max(1024, box.clientWidth)) & ~3, ht = Math.min(1600, Math.max(700, box.clientHeight)) & ~3
  const b = new B.SessionBuilder().destination('desktop').proxyAddress(url).authToken('none').webSocketProtocols(protocols)
    .desktopSize(new B.DesktopSize(w, ht)).renderCanvas(canvas).setCursorStyleCallbackContext(null)
    .setCursorStyleCallback((kind: string, data?: string, x?: number, y?: number) => { canvas.style.cursor = kind === 'url' ? `url(${data}) ${x} ${y}, default` : kind === 'none' ? 'none' : 'default' })
    .remoteClipboardChangedCallback((d: { items: () => { mimeType: () => string, value: () => unknown }[] }) => { for (const i of d.items()) if (i.mimeType().startsWith('text/plain')) h.onText?.(String(i.value())) })
    .forceClipboardUpdateCallback(() => {})
    .extension(m.enableCredssp(false)).extension(m.displayControl(false)).extension(m.legacyGraphics(true)).extension(m.colorDepth(32)).extension(m.clientName('lockdown'))
  const s = await b.connect()
  let live = true, input = false
  const send = (...e: ReturnType<typeof ev.keyPressed>[]) => {
    if (!live || !input) return
    const t = new B.InputTransaction()
    e.forEach(x => t.addEvent(x))
    s.applyInputs(t)
  }
  const at = (e: PointerEvent) => {
    const r = canvas.getBoundingClientRect()
    return ev.mouseMove(Math.round(Math.min(canvas.width - 1, Math.max(0, (e.clientX - r.left) * canvas.width / r.width))), Math.round(Math.min(canvas.height - 1, Math.max(0, (e.clientY - r.top) * canvas.height / r.height))))
  }
  canvas.onpointermove = e => send(at(e))
  canvas.onpointerdown = (e) => { canvas.focus({ preventScroll: true }); canvas.setPointerCapture(e.pointerId); send(at(e), ev.mouseButtonPressed(e.button)) }
  canvas.onpointerup = e => send(at(e), ev.mouseButtonReleased(e.button))
  canvas.oncontextmenu = e => e.preventDefault()
  canvas.onwheel = (e) => { if (input) e.preventDefault(); const v = Math.abs(e.deltaY) >= Math.abs(e.deltaX); send(ev.wheelRotations(v, v ? -e.deltaY : e.deltaX, e.deltaMode as 0)) }
  canvas.onkeydown = (e) => { const c = scan[e.code]; if (c && input) { e.preventDefault(); send(ev.keyPressed(c)) } }
  canvas.onkeyup = (e) => { const c = scan[e.code]; if (c && input) { e.preventDefault(); send(ev.keyReleased(c)) } }
  canvas.onblur = () => { if (live && input) s.releaseAllInputs() }
  h.onOpen()
  s.run().then(() => 'The desktop session ended', () => 'The desktop session was cut').then((why) => { live = false; h.onClose(why) })
  return {
    close: () => { if (live) s.shutdown() },
    type: text => [...text].forEach(c => send(ev.unicodePressed(c), ev.unicodeReleased(c))),
    press: (keys) => { send(...keys.map(k => ev.keyPressed(scan[k]!))); send(...keys.toReversed().map(k => ev.keyReleased(scan[k]!))) },
    paste: (text) => { if (!live) return; const d = new B.ClipboardData(); d.addText('text/plain', text); void s.onClipboardPaste(d) },
    input: (on) => { input = on; if (on) canvas.focus({ preventScroll: true }) }
  }
}

const sym: Record<string, number> = { Escape: 0xff1b, Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Delete: 0xffff, ControlLeft: 0xffe3, AltLeft: 0xffe9, MetaLeft: 0xffeb }

export async function openVnc(box: HTMLElement, url: string, protocols: string[], h: DesktopHooks): Promise<DesktopLink> {
  const { default: RFB } = await import('@novnc/novnc')
  box.replaceChildren()
  const r = new RFB(box, url, { shared: true, wsProtocols: protocols })
  let why = ''
  r.scaleViewport = true
  r.background = 'transparent'
  r.viewOnly = true
  r.addEventListener('connect', () => h.onOpen())
  r.addEventListener('securityfailure', (e) => { why = (e.detail.reason || '').replace(/^lockdown: /, '') || 'The gateway refused the connection' })
  let over = false
  r.addEventListener('disconnect', (e) => { over = true; h.onClose(why || (e.detail.clean ? 'The desktop session ended' : 'The desktop session was cut')) })
  r.addEventListener('clipboard', e => h.onText?.(e.detail.text))
  return {
    close: () => { if (!over) r.disconnect() },
    type: text => [...text].forEach((c) => { const n = c.codePointAt(0)!; r.sendKey(n < 256 ? n : 0x1000000 + n, null) }),
    press: (keys) => { keys.forEach(k => r.sendKey(sym[k]!, k, true)); keys.toReversed().forEach(k => r.sendKey(sym[k]!, k, false)) },
    paste: text => r.clipboardPasteFrom(text),
    input: (on) => { r.viewOnly = !on; if (on) r.focus({ preventScroll: true }) }
  }
}

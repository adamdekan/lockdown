import { Terminal } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'

export function makeTerm(o: ConstructorParameters<typeof Terminal>[0] = {}) {
  return new Terminal({
    fontFamily: '"JetBrains Mono Variable", ui-monospace, monospace', fontSize: 13, lineHeight: 1.25, scrollback: 5000, cursorBlink: true, allowProposedApi: false,
    theme: { background: '#0d0f14', foreground: '#dfe3ec', cursor: '#6489ff', selectionBackground: '#2c3a66', black: '#1a1d25', red: '#ff6b6b', green: '#4cc38a', yellow: '#f2b84b', blue: '#6489ff', magenta: '#c792ea', cyan: '#5cc8d8', white: '#dfe3ec', brightBlack: '#6b7385', brightRed: '#ff8f8f', brightGreen: '#74dba8', brightYellow: '#ffd27a', brightBlue: '#93b0ff', brightMagenta: '#deb0f7', brightCyan: '#8be0ec', brightWhite: '#ffffff' },
    linkHandler: null, ...o
  })
}

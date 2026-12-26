<script setup lang="ts">
import { basicSetup } from 'codemirror'
import { EditorState } from '@codemirror/state'
import { EditorView, keymap } from '@codemirror/view'
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language'
import { yaml } from '@codemirror/lang-yaml'
import { tags } from '@lezer/highlight'

const text = defineModel<string>({ required: true })
const p = defineProps<{ label: string, plain?: boolean }>()
const box = ref<HTMLElement>()
let view: EditorView | undefined
const colors = HighlightStyle.define([
  { tag: [tags.propertyName, tags.definition(tags.propertyName)], color: 'var(--ui-primary)' }, { tag: tags.comment, color: 'var(--ui-text-dimmed)', fontStyle: 'italic' },
  { tag: [tags.string, tags.special(tags.string)], color: 'var(--ui-success)' }, { tag: [tags.number, tags.bool, tags.keyword], color: 'var(--ui-warning)' }
])
onMounted(() => {
  view = new EditorView({ parent: box.value, state: EditorState.create({ doc: text.value, extensions: [basicSetup, ...(p.plain ? [] : [yaml()]), syntaxHighlighting(colors), EditorView.lineWrapping, keymap.of([]),
    EditorView.contentAttributes.of({ 'aria-label': p.label, tabindex: '0' }), EditorView.updateListener.of((u) => { if (u.docChanged) text.value = u.state.doc.toString() })] }) })
})
watch(text, (t) => { if (view && t !== view.state.doc.toString()) view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: t } }) })
onBeforeUnmount(() => view?.destroy())
</script>

<template><div ref="box" class="h-full overflow-hidden" /></template>

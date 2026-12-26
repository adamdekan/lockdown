export default defineAppConfig({
  ui: {
    colors: { primary: 'cobalt', neutral: 'zinc', success: 'emerald', warning: 'amber', error: 'red', info: 'sky' },
    button: { slots: { base: 'font-medium cursor-pointer' } },
    modal: { slots: { overlay: 'backdrop-blur-[2px]', footer: 'justify-end' } },
    input: { slots: { root: 'w-full' } },
    textarea: { slots: { root: 'w-full' } },
    select: { slots: { base: 'w-full' } },
    selectMenu: { slots: { base: 'w-full' } },
    formField: { slots: { label: 'text-sm font-medium', description: 'text-xs text-muted' } }
  }
})

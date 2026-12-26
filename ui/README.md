# The web interface

Nuxt 4 and Nuxt UI, built to static files that the `lockdown` binary carries. `lockdown console`
serves them on the person's own device. There is no server side code, no analytics, and the page
loads nothing from another host.

```sh
npm ci
npm run typecheck
npm run build          # writes to ../cmd/lockdown/web and ../internal/phone/web
cd .. && go build -o bin/lockdown ./cmd/lockdown
bin/lockdown console   # prints a link with a one-time token
```

A binary built without this step works in full on the command line, and its console says that the
interface is missing.

- `app/composables/useNet.ts` follows the verified state of the network. Every page reads from it.
- `app/composables/useDraft.ts` holds the unpublished policy. All forms and the text editor change
  the same draft, and `PublishReview.vue` shows who is affected before an admin signs.
- `app/composables/useSign.ts` and `useUnlock.ts` ask for passphrases. They go to the local program
  and nowhere else, and the page never keeps them.
- `phone/` is the small page for approvals from a phone, an app of its own. A gateway serves it, so
  it must never ask for a passphrase or an admin key. It knows only the passkey.
- Icons are bundled by name. Write them out in the source (`i-lucide-key-round`), never put them
  together at run time.

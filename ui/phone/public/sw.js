// Shows that something waits. The message carries no details, on purpose. This
// worker keeps no copy of the page, so a phone never works with an old one.
self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()))
self.addEventListener('push', e => e.waitUntil(self.registration.showNotification('A request waits for you', { body: 'Open Lockdown to see it.', icon: '/icon-180.png', tag: 'request', renotify: true })))
self.addEventListener('notificationclick', (e) => {
  e.notification.close()
  e.waitUntil(self.clients.matchAll({ type: 'window' }).then(l => l.length ? l[0].focus() : self.clients.openWindow('/')))
})

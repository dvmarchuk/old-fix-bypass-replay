// Bench site for the Apostrophe replay case. Production mode, prebuilt admin UI assets.
// The database is a local MongoDB reached through APOS_MONGODB_URI (a socket the site's user owns).
require('apostrophe')({
  root: module,
  shortName: 'bench',
  baseUrl: 'http://127.0.0.1:3000',
  modules: {
    '@apostrophecms/express': {
      options: {
        address: '127.0.0.1',
        port: 3000,
        session: { secret: process.env.BENCH_SESSION_SECRET }
      }
    },
    '@apostrophecms/uploadfs': {
      options: {
        uploadfs: {
          uploadsPath: '/srv/cell/state/uploads',
          uploadsUrl: '/uploads',
          tempPath: '/srv/cell/state/data/temp/uploadfs'
        }
      }
    },
    // An ordinary page type: editors and contributors may create and edit these.
    'default-page': {},
    // A board-only page type: only admins may create, edit or publish pages of this type.
    'board-page': {}
  }
});

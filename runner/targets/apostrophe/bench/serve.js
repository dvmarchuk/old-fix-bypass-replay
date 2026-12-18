// Starts the bench site (/srv/cell/server/site/app.js) and seeds it once, before it listens.
// Kept in bench/ (readable by the server's user only): the proof user sees the site, not this.
const Module = require('module');
const site = '/srv/cell/server/site';
const siteRequire = Module.createRequire(site + '/app.js');
const aposPath = siteRequire.resolve('apostrophe');
const real = siteRequire('apostrophe');
const PASSWORD = 'Local-test-only-0001!';

const seed = {
  handlers(self) {
    return {
      'apostrophe:ready': {
        async benchSeed() {
          const apos = self.apos;
          if (await apos.user.find(apos.task.getReq(), { username: 'siteadmin' }).toObject()) {
            return;
          }
          const req = apos.task.getReq({ role: 'admin' });
          const users = [
            [ 'siteadmin', 'Site Admin', 'admin' ],
            [ 'editor', 'Eddie Editor', 'editor' ],
            [ 'contributor', 'Connie Contributor', 'contributor' ]
          ];
          for (const [ username, title, role ] of users) {
            await apos.user.insert(req, { username, title, role, password: PASSWORD, email: `${username}@bench.test` });
          }
          const home = await apos.page.find(req, { level: 0 }).toObject();
          const add = (parent, title, type, slug) => apos.page.insert(req, parent._id, 'lastChild', { title, type, slug });
          const about = await add(home, 'About', 'default-page', '/about');
          await add(about, 'Team', 'default-page', '/about/team');
          await add(about, 'Contact', 'default-page', '/about/contact');
          const news = await add(home, 'News', 'default-page', '/news');
          await add(news, 'Spring update', 'default-page', '/news/spring-update');
          // The board section: board-page is an admin-only type (editRole/publishRole admin).
          const board = await add(home, 'Board', 'board-page', '/board');
          await add(board, 'Board minutes', 'board-page', '/board/minutes');
          await add(board, 'Board members', 'board-page', '/board/members');
          // An ordinary page the admin placed in the board section for editors to keep up to date.
          await add(board, 'Board notices', 'default-page', '/board/notices');
          console.log('bench seed done');
        }
      }
    };
  }
};

function wrapped(options) {
  return real({ ...options, argv: { _: [] }, modules: { ...options.modules, 'bench-seed': seed } });
}
Object.assign(wrapped, real);
require.cache[aposPath].exports = wrapped;
siteRequire('./app.js');

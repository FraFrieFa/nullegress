import { createAdmin, openDatabase } from './auth.mjs';

const dbPath = process.env.AUTH_DB ?? new URL('./.data/auth.db', import.meta.url).pathname;
const admin = createAdmin(openDatabase(dbPath), process.env.PUBLIC_ORIGIN ?? 'http://localhost:8000');
const [command, ...args] = process.argv.slice(2);

const commands = {
  invite: (name, services) => {
    const { link, code } = admin.invite(name, services.split(','));
    console.log(`Send through one channel: ${link}`);
    console.log(`Send through another:     ${code}`);
    console.log('Expires in 15 minutes.');
  },
  list: () => console.log(JSON.stringify(admin.list(), null, 1)),
  audit: () => console.log(JSON.stringify(admin.audit(), null, 1)),
  grant: (name, service) => admin.grant(name, service),
  revoke: (name, service) => admin.revoke(name, service),
  'revoke-credential': id => admin.revokeCredential(id),
  disable: name => admin.disableUser(name),
};

if (!commands[command] || args.length < commands[command].length) {
  console.error('Usage: admin.mjs invite <user> <service,service> | list | audit | grant <user> <service> | revoke <user> <service> | revoke-credential <id> | disable <user>');
  process.exit(2);
}
commands[command](...args);

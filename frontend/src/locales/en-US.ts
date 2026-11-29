import mcp from './mcp';
import passwordPolicy from './passwordPolicy';
import security from './security';
import staticIps from './staticIps';
import backups from './backups';
import clientDownloads from './clientDownloads';
import notifications from './notifications';
import sessionAudit from './sessionAudit';
import traffic from './traffic';
import certificate from './certificate';
import syslog from './syslog';
import auth from './auth';
import overview from './overview';
import shell from './shell';
import feedback from './feedback';
import vpn from './en-US/vpn';

export default {
  ...passwordPolicy['en-US'],
  ...security['en-US'],
  ...mcp['en-US'],
  ...staticIps['en-US'],
  ...backups['en-US'],
  ...clientDownloads['en-US'],
  ...notifications['en-US'],
  ...sessionAudit['en-US'], 
  ...traffic['en-US'],
  ...vpn,
  ...certificate['en-US'],
  ...syslog['en-US'],
  ...auth['en-US'],
  ...overview['en-US'],
  ...shell['en-US'],
  ...feedback['en-US'],
};

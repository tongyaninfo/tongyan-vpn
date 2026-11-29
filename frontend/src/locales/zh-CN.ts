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
import vpn from './zh-CN/vpn';

export default {
  ...passwordPolicy['zh-CN'],
  ...security['zh-CN'],
  ...mcp['zh-CN'],
  ...staticIps['zh-CN'],
  ...backups['zh-CN'],
  ...clientDownloads['zh-CN'],
  ...notifications['zh-CN'],
  ...sessionAudit['zh-CN'], 
  ...traffic['zh-CN'],
  ...vpn,
  ...certificate['zh-CN'],
  ...syslog['zh-CN'],
  ...auth['zh-CN'],
  ...overview['zh-CN'],
  ...shell['zh-CN'],
  ...feedback['zh-CN'],
};

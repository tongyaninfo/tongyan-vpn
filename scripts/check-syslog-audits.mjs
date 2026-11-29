import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const storage = 'backend/src/Tongyan.Vpn.Storage/Service/impl';
const classificationFile = storage + '/VpnStore.SyslogAudit.cs';

export function readAuditSources(directory = 'backend/src', files = new Map()) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = directory + '/' + entry.name;
    if (entry.isDirectory() && entry.name !== 'obj' && entry.name !== 'bin') readAuditSources(path, files);
    if (entry.isFile() && entry.name.endsWith('.cs')) files.set(path, readFileSync(path, 'utf8'));
  }
  return files;
}

// 隐藏字面量和注释，保留换行供诊断定位。这样 SQL、说明文字和日志正文里的 Audit(...) 不会成为调用点。
function scan(file, source) {
  const strings = [];
  const protectedText = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|\$*(?<quotes>"{3,})[\s\S]*?\k<quotes>|(?:\$@|@\$|@)"(?:""|[^"])*"|\$?"(?:\\[\s\S]|[^"\\])*"|'(?:\\.|[^'\\])*'/g;
  const code = source.replace(protectedText, value => {
    const token = value.startsWith('/') ? ' ' : '§' + (strings.push(value) - 1);
    return token + '\n'.repeat(value.split('\n').length - 1);
  });
  const original = expression => expression.replace(/§(\d+)/g, (_, i) => strings[+i]);
  const location = offset => file + ':' + (code.slice(0, offset).split('\n').length);
  return { code, file, original, location };
}

function argumentsAt(code, start) {
  const result = [];
  let depth = 0;
  let from = start;
  for (let i = start; i < code.length; i++) {
    const ch = code[i];
    if (depth === 0 && (ch === ',' || ch === ')')) {
      result.push(code.slice(from, i).trim());
      if (ch === ')') return result;
      from = i + 1;
    } else if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
  }
  throw new Error('无法识别调用参数');
}

function* calls(unit, name) {
  for (const match of unit.code.matchAll(new RegExp('\\b' + name + '\\s*\\(', 'g'))) {
    const args = argumentsAt(unit.code, match.index + match[0].length);
    // 三个入口函数的声明有类型，实际调用的同一位置是值。
    if (args[0] === 'SqliteConnection db' || args[0] === 'string actor') continue;
    yield { args, offset: match.index, where: unit.location(match.index) };
  }
}

function readClassifications(unit) {
  const body = unit.code.match(/\bAuditClassification\s*\(string action\)\s*=>\s*action switch\s*\{([^}]+)\}/s)?.[1];
  if (!body) throw new Error(classificationFile + ' 缺少可识别的 AuditClassification');
  const known = new Map();
  const arm = /((?:§\d+\s+or\s+)*§\d+)\s*=>\s*(null|\(\s*§\d+\s*,\s*[0-7]\s*\))/g;
  for (const match of body.matchAll(arm)) {
    for (const token of match[1].match(/§\d+/g)) known.set(JSON.parse(unit.original(token)), match[2] !== 'null');
  }
  return known;
}

// row.Status 来自 UPDATE ... RETURNING。只取 SET status 的结果，不把 WHERE 中的旧状态当成新动作。
function emailResults(units, problems) {
  const statuses = new Map();
  for (const unit of units) for (const { args, where, offset } of calls(unit, 'UpdateEmailOutcome')) {
    const sql = unit.original(args[2] ?? '');
    const target = /\bSET\b[\s\S]*?\bstatus\s*=\s*(CASE\b[\s\S]*?\bEND|'[^']+'|\$p\d+)\s*(?=,|WHERE\b)/i.exec(sql)?.[1];
    const results = target && (/^CASE/i.test(target)
      ? [...target.matchAll(/\b(?:THEN|ELSE)\s+(\S+)/gi)].map(match => match[1])
      : [target]);
    if (!results?.length) { problems.push(where + ' 无法解析 UpdateEmailOutcome 的最终状态'); continue; }
    for (const value of results) {
      const fixed = /^'([\w-]+)'$/.exec(value);
      if (fixed) { statuses.set(fixed[1], where); continue; }
      const parameter = /^\$p(\d+)$/.exec(value);
      const argument = parameter && args[3 + Number(parameter[1])];
      // FinishEmail 先对白名单校验，SQL 参数只能取 guard 中允许的结果。
      const method = unit.code.slice(0, offset).split(/\bvoid FinishEmail\s*\(/).at(-1);
      const guard = argument === 'outcome' && method.match(/\boutcome is not\s*\(((?:§\d+\s+or\s+)*§\d+)\)/);
      if (!guard) { problems.push(where + ' 无法确认邮件结果参数 ' + value); continue; }
      for (const token of guard[1].match(/§\d+/g)) statuses.set(JSON.parse(unit.original(token)), where);
      // 重试耗尽等业务规则可以在通过校验后改写最终状态，改写目标同样需要分类。
      for (const change of method.matchAll(/\boutcome\s*=(?!=)\s*([^;]+);/g)) {
        if (/^§\d+$/.test(change[1])) statuses.set(JSON.parse(unit.original(change[1])), where);
        else problems.push(where + ' 无法确认邮件状态改写 ' + unit.original(change[1]));
      }
    }
  }
  return statuses;
}

function auditActions(unit, call, index, statuses) {
  const { args, offset } = call;
  const named = args.find(arg => /^action\s*:/.test(arg));
  const action = (named ?? args[index] ?? '').replace(/^action\s*:\s*/, '');
  const prefix = unit.code.slice(0, offset);
  // RecordAudit 的参数在调用方检查。按配对花括号识别实际方法边界，允许内部出现 C# 属性模式或条件块。
  if (action === 'action' && unit.file === storage + '/VpnStore.cs') {
    const declaration = /\bvoid RecordAudit\([^{}]+\)\s*\{/.exec(prefix);
    if (declaration) {
      const body = prefix.slice(declaration.index + declaration[0].length);
      let depth = 1;
      for (const ch of body) {
        if (ch === '{') depth++;
        if (ch === '}' && --depth === 0) break;
      }
      if (depth > 0 && !/\baction\s*=(?!=)|\b(?:out|ref)\s+action\b/.test(body)) return [];
    }
  }

  const fixed = /^§\d+$/.test(action) && unit.original(action).match(/^"([^"\\]+)"$/);
  if (fixed) return [[fixed[1], call.where]];
  const choice = action.match(/^[^?]*\?\s*(§\d+)\s*:\s*(§\d+)$/);
  if (choice) return choice.slice(1).map(token => [JSON.parse(unit.original(token)), call.where]);

  // 配置更新先按开关前后状态求值，再调用 Audit。检查所有分支的返回值，包括默认分支。
  if (/^\w+$/.test(action)) {
    const assigned = prefix.match(new RegExp('\\b(?:string|var)\\s+' + action + '\\s*=\\s*[^;{}]+switch\\s*\\{([^{}]*)\\}\\s*;\\s*$', 's'));
    if (assigned) {
      const arms = [...assigned[1].matchAll(/=>\s*(§\d+)\s*(?=,|$)/g)];
      if (arms.length === assigned[1].split('=>').length - 1 && arms.length)
        return arms.map(match => [JSON.parse(unit.original(match[1])), call.where]);
    }
  }
  if (unit.original(action) === '"email.test." + row.Status' && statuses.size)
    return [...statuses].map(([status, where]) => ['email.test.' + status, call.where + '（状态来源 ' + where + '）']);
  throw new Error('未识别的审计动作表达式 ' + unit.original(action).trim());
}

export function checkAuditSources(files) {
  const units = [...files].map(([file, source]) => scan(file, source));
  const known = readClassifications(units.find(unit => unit.file === classificationFile));
  const problems = [];
  const statuses = emailResults(units, problems);
  const used = new Set();
  for (const unit of units) for (const [method, index] of [['Audit', 3], ['RecordAudit', 1]]) {
    for (const call of calls(unit, method)) {
      try {
        for (const [action, source] of auditActions(unit, call, index, statuses)) {
          used.add(action);
          if (!known.has(action)) problems.push(source + ' 未明确分级或仅本地的审计动作 ' + action);
          else if (known.get(action) && !/^[a-zA-Z0-9_.-]{1,32}$/.test(action))
            problems.push(source + ' 审计动作无法直接作为 RFC 5424 MSGID ' + action);
        }
      } catch (error) { problems.push(call.where + ' ' + error.message); }
    }
  }
  return { count: used.size, problems };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { count, problems } = checkAuditSources(readAuditSources());
  if (problems.length) {
    console.error(problems.join('\n'));
    process.exitCode = 1;
  } else console.log('Syslog 审计动作覆盖检查通过，共 ' + count + ' 个生产动作。');
}

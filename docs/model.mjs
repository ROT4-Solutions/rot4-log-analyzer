export const LEVELS=['critical','error','warn','info','debug','unknown'];
const RULES=[['Authentication failures',/\b(failed password|authentication fail(?:ed|ure)|invalid credentials|login fail(?:ed|ure)|logon failure|access denied)\b/i],['Privilege or account changes',/\b(sudo|privilege escalation|account created|user added|password changed)\b/i],['Connectivity or timeout',/\b(timeout|timed out|connection refused|connection reset|unreachable)\b/i],['Malware-related keywords',/\b(malware|ransomware|trojan|virus detected|quarantine)\b/i],['Service failure',/\b(service failed|service stopped|crash(?:ed)?|fatal error|panic)\b/i]];
const ALIASES=Object.freeze({critical:'critical',crit:'critical',fatal:'critical',emerg:'critical',emergency:'critical',alert:'critical',error:'error',err:'error',warning:'warn',warn:'warn',info:'info',notice:'info',debug:'debug',trace:'debug'});
const norm=value=>{const key=String(value).toLowerCase();return Object.hasOwn(ALIASES,key)?ALIASES[key]:'unknown';};
export function parse(text){
 if(typeof text!=='string'||text.length>5*1024*1024)throw RangeError('Log exceeds the 5 MB text limit.');
 const events=[],counts=Object.fromEntries(LEVELS.map(x=>[x,0])),indicators=Object.fromEntries(RULES.map(([k])=>[k,0]));const lines=text.split(/\r?\n/);if(lines.length>100001)throw RangeError('Maximum 100,000 lines.');
 for(let i=0;i<lines.length;i++){const raw=lines[i];if(!raw.trim())continue;if(raw.length>65536)throw RangeError('A line exceeds 65,536 characters.');let level='unknown',display=raw;
 if(raw.trimStart().startsWith('{')){try{const j=JSON.parse(raw);if(j&&typeof j==='object'){level=norm(j.level??j.severity??'');if(typeof j.message==='string')display=j.message;}}catch{}}
 if(level==='unknown'){const m=/\b(critical|crit|fatal|emerg|emergency|alert|error|err|warning|warn|info|notice|debug|trace)\b/i.exec(raw);if(m)level=norm(m[1]);}
 counts[level]++;for(const [key,regex] of RULES)if(regex.test(raw))indicators[key]++;events.push({line:i+1,level,message:display});}
 return {events,counts,indicators};
}
export function filterEvents(events,level,query){const q=query.toLowerCase();return events.filter(e=>(level==='all'||e.level===level)&&e.message.toLowerCase().includes(q));}
export function summary(result){return {eventCount:result.events.length,severityCounts:{...result.counts},reviewIndicators:{...result.indicators},method:'Heuristic line-level classification; raw events omitted.'};}

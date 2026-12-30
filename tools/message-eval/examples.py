"""Render only the fictional pairs, with live local predictions for both channels."""
import csv
from html import escape
from pathlib import Path

from evaluate import root, score

names = dict(jobfee='Recruitment', task='Task earnings', code='Private code', cashcourier='Courier',
             callback='Purchase dispute', devicecode='Linked devices', mobile_money='Mobile money',
             ad='Promotion', professional='Professional services')
pairs = []
for path in (root/'app/src/test/resources/public_patterns.tsv', Path(__file__).with_name('transfer.tsv'),
             Path(__file__).with_name('reported.tsv')):
    with path.open(encoding='utf8') as f:
        pairs.extend(csv.reader(f, delimiter='\t'))
rows = [(None, topic, mode, label, body) for topic, *texts in pairs
        for label, body in enumerate(texts) for mode in ('email', 'sms')]
results = score(list(enumerate(rows)))
print("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vigil | Message comparisons</title>
<style>
*{box-sizing:border-box}body{font:17px/1.5 system-ui;color:#122d38;background:#f1f6f5;margin:0}
main{max-width:1040px;margin:auto;padding:5vw 4vw}h1{font-size:clamp(32px,6vw,56px);letter-spacing:-.05em;line-height:1.1;margin:.4em 0}
header{max-width:710px}strong,b{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:#046a61}
input{width:100%;font:inherit;padding:12px;border:1px solid #89a6a9;border-radius:10px}
section{break-inside:avoid;margin:2em 0}h2{font-size:19px;margin:0 0 .65em}
article{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,310px),1fr));gap:12px}
div{padding:20px;background:white;border:1px solid #d9e4e3;border-radius:14px;display:flex;flex-direction:column}
div+div b{color:#a33b1b}small{margin-top:auto;color:#355568;font-size:14px}mark{background:#ffebac;padding:2px}
@media print{input,label{display:none}}
</style>
<main><header><strong>Vigil &nbsp; / &nbsp; Android scanner</strong><h1>What changed in the request?</h1>
<p>Compare 48 fictional message pairs. Read what the sender wants you to do, how, and why.
Each card shows the offline scanner’s decision for the same text by email and SMS.
Highlighted decisions disagree with the intended label. A message without a warning can still be unsafe.</p>
</header>
<input type="search" aria-label="Search messages" placeholder="Search by topic or phrase" id="query">
<p><label><input style="width:auto" type="checkbox" id="errors"> Only show disagreements</label></p>
<output id="count" aria-live="polite">48 pairs</output>""")
for index, (topic, *texts) in enumerate(pairs):
    print(f'<section><h2>{index+1:02d} &nbsp; {escape(names.get(topic, topic.title()))}</h2><article>')
    for label, body in enumerate(texts):
        title = 'Risky request' if label else 'Ordinary message'
        print(f'<div><b>{title}</b><p>{escape(body)}</p><small>')
        decisions = []
        for offset, mode in enumerate(('Email', 'SMS')):
            flag, severity = results[index*4+label*2+offset]
            decision = mode + ' · ' + (severity.lower() + ' risk' if flag else 'no alert')
            decisions.append(decision if flag == label else f'<mark>{decision}</mark>')
        print(' &nbsp; / &nbsp; '.join(decisions), '</small></div>')
    print('</article></section>')
print("""</main><script>
const query=document.querySelector('#query'),errors=document.querySelector('#errors');
function filter(){
 let n=0;
 for(const item of document.querySelectorAll('section')){
   item.hidden=(errors.checked && !item.querySelector('mark')) ||
      !item.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
   if(!item.hidden)n++;
 }
 document.querySelector('#count').textContent=n+(n===1?' pair':' pairs');
}
query.oninput=errors.onchange=filter;
</script></html>""")

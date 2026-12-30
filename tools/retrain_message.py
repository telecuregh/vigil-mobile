"""Fine-tune Vigil's last English encoder block, pooler and classifier from the v236 weight-only ONNX export.
Run from the project root with the original ONNX and a new working directory as arguments.
Uses the local ml/message/v236 training kit. Never reads an inbox or downloads a dataset.
With --context, supply the revision 2 base. The email specialist is mail_context.onnx.
The blended message.onnx is a comparison candidate only. Do not install it over revision 2.
"""
import sys, json, hashlib, random
from pathlib import Path
import numpy as np
import onnx
from onnx import numpy_helper as nh
import onnxruntime as ort
import torch
from torch.nn import functional as F
from tokenizers import BertWordPieceTokenizer

sys.path.insert(0, "ml/message/v236")
import common as C

base, out = map(Path, sys.argv[1:3])
out.mkdir(exist_ok=True,parents=True)
revision3 = '--context' in sys.argv[3:]
preserve = '--preserve' in sys.argv[3:]
if preserve and not revision3:
    raise ValueError('--preserve requires --context')
expected = ('cc2c2d7ddaf8c637684967ec36effaa622ad50a310aa0cfeb4f2767829b9202e' if revision3 else
            '74c0118a09345e6f626deb1398641084bcc8f942b48ff930cb915cb1d04c99f0')
if hashlib.sha256(base.read_bytes()).hexdigest() != expected:
    raise ValueError('Unexpected starting model')
torch.manual_seed(241)
torch.set_num_threads(3)
random.seed(241)
assets = Path(C.ASSETS)
data = Path(C.EXAMS)
tk = BertWordPieceTokenizer(str(assets/'message_words.txt'))
tk.enable_truncation(max_length=224)
options = ort.SessionOptions()
options.intra_op_num_threads = 3
options.inter_op_num_threads = 1
def rows(file):
    return [l.split('\t') for l in (data/file).read_text().splitlines() if l]

def gate(n):
    name = 'gate_messages' + ('_'+str(n) if n>1 else '') + '.tsv'
    return [(C.clean(r),int(r['label']=='scam')) for r in C.rows(data/name)]

dev = gate(2)
exam = gate(3)+gate(4)
check = [(C.norm(t),int(y=='scam')) for y,t in (l.split('\t') for l in (assets/'model_check.tsv').read_text().splitlines())]
protected = {t for t,y in dev+exam+check}
phrases = set().union(*(C.six_words(t) for t in protected))
train = {}
def add(t,y,weight=1):
    s = C.norm(t)
    if s in protected or C.six_words(s) & phrases: return
    if s in train:
        assert train[s][0] == y
    train[s] = (y,max(weight,train.get(s,(0,0))[1]))
for file in sorted(Path(C.DATA).glob('*.tsv')):
    for r in C.rows(file): add(C.clean(r),int(r['label']=='scam'))
for t,y in gate(1): add(t,y)
print('Prior examples',len(train))
for category,subject,body in rows('original_mail.tsv'):
    # Avoid the fictional subject labels giving away the answer. Exclude ambiguous spam.
    if category=='UNWANTED AND SUSPICIOUS':
        if subject not in ('Chain letter','Unwanted miracle product ad','Unrequested advertising','Invoice for an unknown order','Suspicious shared document'):
            add(body,1,4)
    else:
        add('Subject: '+subject+'\n'+body,0,2)
        add(body,0,1)
for channel,topic,label,body in rows('expanded_pairs.tsv'):
    add(('Subject: '+topic+'\n' if channel=='Email' else '')+body,int(label=='review'),4)
for label,body in rows('original_sms.tsv'):
    if label=='Known sender with unusual behavior': add(body,1,4)
    elif label not in ('Suspected spam number','Possible impersonator','Repeated unsolicited sender','Previously blocked number'): add(body,0,2)
for file in ['original_threads.tsv','original_sms_threads.tsv']:
    for case,sender,date,*content in rows(file):
        # A change of payment destination warrants verification, not a binary identity label.
        if case.startswith('03'): continue
        body=content[-1]
        y=int(case.startswith('19') and ('codes' in body or 'verification code' in body))
        add(body,y,4 if y else 1)
if revision3:
    from message_context_training import examples
    before = set(train)
    for t, y in examples():
        add(t, y, 2)
    added = train.keys() - before
    print('Additional context', len(added), 'positive', sum(train[t][0] for t in added))
print('Training',len(train),'positive',sum(y for y,w in train.values()),'validation',len(dev),'reserved',len(exam))
graph=onnx.load(base)
cut='/m/bert/encoder/layer.4/output/LayerNorm/LayerNormalization_output_0'
graph.graph.output.append(onnx.helper.make_tensor_value_info(cut,onnx.TensorProto.FLOAT,['b','s',256]))
session=ort.InferenceSession(graph.SerializeToString(),options)
del graph.graph.output[-1]
def batch(texts):
    ids=[tk.encode(t).ids for t in texts]
    a=np.zeros((len(ids),max(map(len,ids))),np.int64)
    for i,row in enumerate(ids): a[i,:len(row)]=row
    return dict(input_ids=a,attention_mask=(a!=0).astype(np.int64))
def features(texts):
    values={}
    order=sorted(texts,key=len)
    for i in range(0,len(order),24):
        part=order[i:i+24]
        b=batch(part)
        logits,x=session.run(None,b)
        for t,z,h,n in zip(part,logits,x,b['attention_mask'].sum(1)):
            values[t]=(torch.from_numpy(h[:n].copy()),torch.from_numpy(z.copy()))
    return values
cached=features(list(train)+[t for t,y in dev])
print('Frozen layers complete')

# Compute only the [CLS] output in the last block. It attends to all earlier positions.
init={i.name:i for i in graph.graph.initializer}
params={}
keys={}
def register(name,key,transpose=False):
    keys[name]=(key,transpose)
    if key in init:
        a=nh.to_array(init[key])
    else:
        assert not nh.to_array(init[key+'_z']).any()
        a=nh.to_array(init[key+'_q'])*nh.to_array(init[key+'_s'])
    params[name]=torch.nn.Parameter(torch.tensor(a.T.copy() if transpose else a.copy()))
for name,part in zip(('q','k','v','a','up','down'),('attention.self.query','attention.self.key','attention.self.value','attention.output.dense','intermediate.dense','output.dense')):
    node=next(n for n in graph.graph.node if n.name=='/m/bert/encoder/layer.5/'+part.replace('.','/')+'/MatMul')
    register(name,node.input[1],True)
    register(name+'b','m.bert.encoder.layer.5.'+part+'.bias')
for name,part in [('n1','attention.output.LayerNorm'),('n2','output.LayerNorm'),('pool','pooler.dense'),('head','classifier')]:
    key={'head':'m.classifier','pool':'m.bert.pooler.dense'}.get(name,'m.bert.encoder.layer.5.'+part)
    register(name,key+'.weight')
    register(name+'b',key+'.bias')

def forward(texts,training=False):
    xs=[cached[t][0] for t in texts]
    x=torch.nn.utils.rnn.pad_sequence(xs,batch_first=True)
    mask=torch.arange(x.size(1))[None,:] < torch.tensor(list(map(len,xs)))[:,None]
    def linear(h,k): return F.linear(h,params[k],params[k+'b'])
    def norm(h,k): return F.layer_norm(h,(256,),params[k],params[k+'b'],1e-12)
    def heads(z): return z.reshape(len(texts),-1,8,32).transpose(1,2)
    attn=F.scaled_dot_product_attention(heads(linear(x[:,:1],'q')),heads(linear(x,'k')),heads(linear(x,'v')),attn_mask=mask[:,None,None,:])
    h=norm(x[:,0]+linear(attn.reshape(len(texts),256),'a'),'n1')
    h=norm(h+linear(F.gelu(linear(h,'up')),'down'),'n2')
    return linear(F.dropout(torch.tanh(linear(h,'pool')),0.08,training),'head')

probe=list(train)[:24]
gap=(forward(probe)-torch.stack([cached[t][1] for t in probe])).abs().max().item()
print('Logit reconstruction error',gap)
assert gap<0.002  # bounded float differences between fused ONNX and PyTorch attention

def export(path):
    for name,(key,transpose) in keys.items():
        a=params[name].detach().numpy()
        if transpose: a=a.T
        if key in init:
            init[key].CopyFrom(nh.from_array(a,key))
        else:
            scale=np.maximum(np.abs(a).max(axis=0),1e-8)/127
            q=np.clip(np.round(a/scale),-127,127).astype(np.int8)
            init[key+'_q'].CopyFrom(nh.from_array(q,key+'_q'))
            init[key+'_s'].CopyFrom(nh.from_array(scale,key+'_s'))
    onnx.checker.check_model(graph)
    onnx.save(graph,path)

def measure(model,records):
    probs=[]
    for t,y in records:
        z=model.run(['logits'],batch([t]))[0][0]
        probs.append(float(1/(1+np.exp(z[0]-z[1]))))
    y=np.array([label for t,label in records],bool)
    p=np.array(probs)
    result={'scams':int(y.sum()),'routine':int((~y).sum()),'auc':round(float(C.auc(y,p)),5)}
    for threshold in (.6,.8,.965):
        result[str(threshold)]=[int((p[y]>=threshold).sum()),int((p[~y]>=threshold).sum())]
    return result

dev0=measure(session,dev)
print('Validation baseline',dev0)
opt=torch.optim.AdamW(params.values(),lr=0.000035,weight_decay=.01)
for epoch in range(3):
    samples=[t for t,(_,w) in train.items() for _ in range(w)]
    random.shuffle(samples)
    batches=[samples[i:i+32] for i in range(0,len(samples),32)]
    for texts in batches:
        targets=torch.tensor([train[t][0] for t in texts])
        logits=forward(texts,True)
        old=torch.stack([cached[t][1] for t in texts])
        replay=F.kl_div(F.log_softmax(logits/2,dim=1),F.softmax(old/2,dim=1),reduction='batchmean')*4
        loss=F.cross_entropy(logits,targets,weight=torch.tensor([1.,1.22]),label_smoothing=.015)+.25*replay
        if preserve:
            # Teach the new pairs directly. For historical examples preserve
            # the old logit margin, especially around the decision boundary.
            fresh = torch.tensor([t in added for t in texts])
            margin = logits[:,1] - logits[:,0]
            previous = old[:,1] - old[:,0]
            fit = F.binary_cross_entropy_with_logits(margin, targets.float(), reduction='none',
                                                    pos_weight=torch.tensor(1.5))
            stability = (margin - previous).square() * torch.where(previous.abs() < 2.5, 1., .12)
            loss = torch.where(fresh, fit, stability).mean()
        opt.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(params.values(),1.)
        opt.step()
    path=out/f'pass-{epoch+1}.onnx'
    export(path)
    candidate=ort.InferenceSession(str(path),options)
    print(path.name,measure(candidate,dev))

if revision3 and not preserve:
    # The second pass is evaluated as a specialist, separately from the
    # blended general model and the experimental --preserve comparison.
    (out/'mail_context.onnx').write_bytes((out/'pass-2.onnx').read_bytes())

# Weight averaging limits drift on long messages. Average integer codes and
# their per-column scales separately to stay on the original quantization grid.
chosen = onnx.load(base)
other = {i.name: nh.to_array(i) for i in onnx.load(out/'pass-2.onnx').graph.initializer}
for i in chosen.graph.initializer:
    a = nh.to_array(i)
    if np.array_equal(a,other[i.name]):
        continue
    if a.dtype == np.float32:
        i.CopyFrom(nh.from_array(a+(other[i.name]-a)*.2,i.name))
    elif a.dtype == np.int8:
        i.CopyFrom(nh.from_array(np.rint(a.astype(float)+(other[i.name].astype(float)-a)*.2).astype(np.int8),i.name))
    else:
        raise ValueError(i.name)
# Smallest tested shift restoring the baseline count at 0.8 on validation.
if not revision3:
    bias=next(i for i in chosen.graph.initializer if i.name=='m.classifier.bias')
    bias.CopyFrom(nh.from_array(nh.to_array(bias)+np.array([-.05,.05],dtype='float32'),bias.name))
onnx.checker.check_model(chosen)
onnx.save(chosen,out/'message.onnx')
report={}
for name,file in [('baseline',base),('candidate',out/'message.onnx')]:
    s=ort.InferenceSession(str(file),options)
    scores={k:measure(s,items) for k,items in [('exam',exam),('check',check),('dev',dev)]}
    print(name,scores)
    report[name]=scores
    golden=json.loads((data/'message-model.json').read_text())
    for entry in golden:
        t=C.norm(entry['text'])
        b=batch([t])
        assert b['input_ids'][0].tolist()==entry['ids']
        z=s.run(None,b)[0][0]
        p=round(float(1/(1+np.exp(z[0]-z[1]))),3)
        print(name,entry['p'],p)
        entry['p']=p
    if name=='candidate': (out/'message-model.json').write_text(json.dumps(golden,ensure_ascii=False,indent=1)+'\n')
(out/'results.json').write_text(json.dumps(report,indent=2)+'\n')

# Additional regression suites, excluding normalized duplicates and shared six-word sequences.
used = set(train) | protected
shared = set().union(*(C.six_words(t) for t in used))
extra = [(C.clean(r),int(r['label']=='scam')) for r in C.rows(data/'fresh_messages.tsv')]
extra += [(C.norm(t),int(y)) for y,region,t in rows('world_messages.tsv')]
extra = list(dict.fromkeys((t,y) for t,y in extra if t not in used and not (C.six_words(t)&shared)))
additional={}
for name,file in [('baseline',base),('candidate',out/'message.onnx')]:
    s=ort.InferenceSession(str(file),options)
    additional[name]=measure(s,extra)
    print(name,additional[name])
(out/'additional.json').write_text(json.dumps(additional,indent=2)+'\n')

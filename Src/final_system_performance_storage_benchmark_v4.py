#!/usr/bin/env python3
"""Master benchmark for the existing healthcare research prototype.
Run from project root with .venv/bin/python3 src/<this file> --help.
No fabricated results; no secret values in reports. Cloud reads/writes opt-in.
"""
import argparse, base64, csv, dataclasses, hashlib, importlib, json, os
import platform, statistics, sys, tempfile, time, uuid, math
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

SRC = Path(__file__).resolve().parent
ROOT = SRC.parent if SRC.name.lower() == 'src' else SRC
sys.path.insert(0, str(SRC))
DATA = ROOT / 'Data'
POLICY = dict(role='Doctor', specialty='Infectious Disease', license_status='Active', hospital='Hospital-A')

def require(ok, message):
    if not ok: raise RuntimeError(message)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def representation(obj):
    # Explicit research-simulator JSON encoding, not a real group serialization.
    if dataclasses.is_dataclass(obj): return representation(dataclasses.asdict(obj))
    if isinstance(obj, dict): return {str(k): representation(v) for k,v in obj.items()}
    if isinstance(obj, (tuple,list)): return [representation(v) for v in obj]
    if isinstance(obj, bytes): return {'hex':obj.hex()}
    if obj is None or isinstance(obj,(str,int,float,bool)): return obj
    raise TypeError('Unsupported serialization type: '+type(obj).__name__)

class Bench:
    def __init__(self): self.rows=[]; self.sizes=[]; self.issues=[]; self.context=''; self.iteration=0
    def timed(self, phase, name, fn, *args, **kwargs):
        start=time.perf_counter_ns()
        try: value=fn(*args, **kwargs)
        except Exception:
            raise
        self.rows.append(dict(phase=phase, operation=name, cohort=self.context, iteration=self.iteration, ms=(time.perf_counter_ns()-start)/1e6))
        return value
    def size(self, phase, name, n, kind, scope=''):
        self.sizes.append(dict(phase=phase, component=name, cohort=self.context, iteration=self.iteration, bytes=n, KiB=n/1024, representation=kind, scope=scope))
    def obj(self, phase, name, value):
        try: self.size(phase,name,self.timed(phase,'benchmark_serialize_'+name,lambda:len(canonical(representation(value)))),'prototype JSON representation; not canonical group bytes')
        except (TypeError, ValueError) as e: self.issue(phase,name,type(e).__name__)
    def issue(self, phase, operation, reason):
        self.issues.append(dict(phase=phase, operation=operation, cohort=self.context, iteration=self.iteration, reason=reason))
        print(f'  NOT MEASURED / FAILED: {operation}: {reason}',flush=True)
    def export(self,out):
        out.mkdir(parents=True,exist_ok=True)
        def write(name,rows,fields):
            with (out/name).open('w',newline='',encoding='utf-8') as f:
                w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
        write('timing_raw.csv',self.rows,['phase','operation','cohort','iteration','ms'])
        write('storage_raw.csv',self.sizes,['phase','component','cohort','iteration','bytes','KiB','representation','scope'])
        write('issues.csv',self.issues,['phase','operation','cohort','iteration','reason'])
        groups=defaultdict(list)
        for r in self.rows: groups[(r['phase'],r['operation'],r['cohort'])].append(r['ms'])
        summaries=[]
        for (p,op,c),v in sorted(groups.items()):
            summaries.append(dict(phase=p,operation=op,cohort=c,n=len(v),mean_ms=statistics.mean(v),median_ms=statistics.median(v),stdev_ms=statistics.stdev(v) if len(v)>1 else None,p95_ms=sorted(v)[math.ceil(.95*len(v))-1],min_ms=min(v),max_ms=max(v)))
        write('timing_summary.csv',summaries,['phase','operation','cohort','n','mean_ms','median_ms','stdev_ms','p95_ms','min_ms','max_ms'])
        (out/'results.json').write_text(json.dumps(dict(timing=summaries,storage=self.sizes,issues=self.issues),indent=2))

def local_access(b,pid,doctor,cloud=False,writes=False):
    import Full_secure_emr_access as f
    import distributed_secure_access_flow as d
    import distributed_mkipse as m
    import pki_manager as p
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from patient_identity import resolve_patient_identity
    t=b.timed; first_row=len(b.rows); start=time.perf_counter_ns()
    identity=t(4,'patient_identity',resolve_patient_identity,pid)
    # File path from documented naming convention; resolver must also succeed.
    path=DATA/'Encrypted'/f'patient_{pid}_encrypted.json'
    doc=t(4,'local_encrypted_json_read_parse',lambda:json.loads(path.read_text())); full=str(doc['patient_reference'])
    require(full==pid or full.startswith(pid+'-'),'Patient binding failed')
    cert=t(4,'certificate_chain',p.verify_user_certificate_chain,doctor,POLICY['hospital'])
    # Accept bool or explicitly named validation field; never treat arbitrary dict as success.
    if isinstance(cert,dict): cert=next((cert[k] for k in ('valid','success','passed','chain_valid','verified','pass') if k in cert),None)
    elif isinstance(cert,tuple): cert=cert[0]
    require(cert is True,'Certificate verification did not return explicit success; inspect API')
    creds=t(4,'credential_load',f.get_credentials,doctor)
    verified=t(4,'credential_signature_verification',lambda:[f.verify_credential(c,doctor) for c in creds])
    require(t(4,'required_credentials_check',f.required_credentials_present,verified),'Credentials invalid')
    claims=t(4,'combine_verified_claims',f.combine_verified_claims,verified); profile={k:claims.get(k) for k in POLICY}
    checks=t(4,'rbac_abac',f.evaluate_policy,profile,POLICY); require(all(checks.values()),'Policy denied')
    _,words=t(3,'keyword_load',d.load_keyword_file,DATA/'Keywords'/f'patient_{pid}_keywords.json')
    words=t(3,'keyword_normalization',lambda:[d.normalize_keyword(w) for w in words]); words=[w for w in words if w]; require(len(words)>=5,'Need five actual keywords')
    x,y,inner=t(4,'access_vector',d.make_policy_and_doctor_vectors,POLICY,profile); require(inner==0,'Access vector mismatch')
    auth=t(5,'dkc_authorization',m.authorize_keygen,doctor,pid); require(auth['approved'],'DKC denied'); b.obj(5,'authorization_state',auth)
    setup=t(1,'distributed_setup_including_vss',m.distributed_setup); require(setup['vss_pass'],'VSS failed'); b.obj(1,'setup_state',setup)
    kg=t(2,'distributed_keygen_including_mpc_vss',m.distributed_keygen,setup,profile); require(kg['beta_inverse_check'] and kg['mpc_vss_pass'],'KeyGen failed'); b.obj(2,'doctor_key',kg['key'])
    ct=t(3,'mkipse_enc',d.mkipse_encrypt_index,setup,words,x,pid); b.obj(3,'encrypted_index',ct)
    td=t(3,'mkipse_trapdoor',d.mkipse_trapdoor,kg['key'],words[:5],y); b.obj(3,'trapdoor',td)
    sr=t(3,'mkipse_search',d.mkipse_search,ct,td); require(sr['match'],'Search failed'); b.obj(3,'search_output',sr)
    dec=t(3,'mkipse_dec',d.mkipse_dec,ct,sr,kg['key']); require(dec['success'],'MK-IPSE Dec failed')
    body=t(6,'local_encrypted_file_read',path.read_bytes); record='FINAL-EMR-'+pid.upper()
    if cloud:
        s=t(7,'storage_module_import',importlib.import_module,'storage_audit_layer')
        boto3=t(7,'boto3_import',importlib.import_module,'boto3')
        # Use existing storage module's configured bucket and existing ledger record.
        ledger=t(7,'fabric_get_emr',s.get_emr,record)
        if isinstance(ledger,tuple): ledger=ledger[0]
        require(isinstance(ledger,dict),'Inspect get_emr return format')
        require(ledger.get('success') is True,'Fabric GetEMR did not return success')
        ledger=ledger['record']
        require(isinstance(ledger,dict),'Fabric record must be a dictionary')
        require(ledger.get('recordId')==record and ledger.get('status')=='ACTIVE','Unexpected or inactive Fabric record')
        key=ledger['s3ObjectKey']; bucket=ledger['s3Bucket']
        require(bucket,'No bucket configured')
        client=t(7,'s3_client_initialization',boto3.client,'s3',region_name=getattr(s,'REGION','us-east-2'))
        def download():
            response=client.get_object(Bucket=bucket,Key=key)
            try:return response['Body'].read()
            finally:response['Body'].close()
        body=t(7,'s3_get',download)
        require(t(7,'ciphertext_sha256',lambda:hashlib.sha256(body).hexdigest())==ledger['ciphertextHash'],'Ledger hash mismatch')
        b.size(8,'ledger_metadata',t(8,'benchmark_serialize_ledger_metadata',lambda:len(canonical(ledger))),'canonical JSON logical payload; not physical ledger')
        b.size(8,'s3_encrypted_object',len(body),'actual retrieved object bytes')
    else:
        require(t(6,'local_ciphertext_sha256',lambda:hashlib.sha256(body).hexdigest())==hashlib.sha256(path.read_bytes()).hexdigest(),'Local read mismatch')
    dek=t(6,'threshold_aes_recovery_including_authorization',f.recover_threshold_aes_key,doctor,pid); require(dek['fingerprint_pass'],'DEK fingerprint failed'); key=dek['key']; b.size(6,'aes_dek',len(key),'raw key length only')
    # Existing decryption helper checks full FHIR reference and AES authentication.
    tmp=t(6,'temporary_directory_creation',tempfile.TemporaryDirectory)
    try:
        tmpfile=Path(tmp.name)/'encrypted.json'; t(6,'temporary_ciphertext_write',tmpfile.write_bytes,body)
        decrypted=t(6,'emr_decrypt_and_parse',f.decrypt_real_emr,key,tmpfile,full)
    finally:
        t(6,'temporary_directory_cleanup',tmp.cleanup)
    expected,_=t(6,'expected_hash_lookup',f.find_expected_hash,decrypted['encrypted_document'],full)
    require(expected and decrypted['calculated_hash']==expected,'Plaintext integrity failed')
    plaintext=decrypted['plaintext_bytes']; b.size(6,'plaintext_emr',len(plaintext),'actual plaintext byte length only'); b.size(6,'encrypted_emr',len(body),'actual encrypted JSON bytes')
    # Re-encrypt in memory with fresh nonce, using the existing authenticated payload AAD.
    aad,nonce=t(6,'aes_reencrypt_preparation',lambda:(base64.b64decode(json.loads(body)['aad_base64']),os.urandom(12)))
    encrypted=t(6,'aes_gcm_encrypt_in_memory',AESGCM(key).encrypt,nonce,plaintext,aad)
    b.size(6,'aes_ciphertext_and_tag',len(encrypted),'raw AES-GCM ciphertext including tag')
    if cloud:
        if writes:
            t(7,'fabric_record_access',s.record_access,record,doctor,'READ_EMR','AUTHORIZED')
        history=t(7,'fabric_get_access_history',s.get_access_history,record)
        if isinstance(history,tuple):history=history[0]
        b.size(8,'audit_history',t(8,'benchmark_serialize_audit_history',lambda:len(canonical(history))),'logical JSON payload; includes existing events')
    total=(time.perf_counter_ns()-start)/1e6
    measured=sum(r['ms'] for r in b.rows[first_row:])
    residual=total-measured
    benchmark_only=sum(r['ms'] for r in b.rows[first_row:] if r['operation'].startswith('benchmark_serialize_') or r['operation'] in ('aes_reencrypt_preparation','aes_gcm_encrypt_in_memory'))
    for name,value in [('instrumented_access_total',total),('sum_individual_operations',measured),('unattributed_overhead',residual),('benchmark_only_timed',benchmark_only),('total_minus_known_benchmark_work',total-benchmark_only)]:
        b.rows.append(dict(phase=9,operation=name,cohort=b.context,iteration=b.iteration,ms=value))
    print(f'  Timing reconciliation: total={total:.3f} ms; timed={measured:.3f} ms; residual={residual:.3f} ms',flush=True)
    # Total includes instrumentation and in-memory re-encryption; not raw production latency.

def inventory(b):
    for label, directory in [('PKI',ROOT/'PKI'),('signed_credentials',ROOT/'Credentials'/'FinalIssued'),('encrypted_EMRs',DATA/'Encrypted'),('keyword_files',DATA/'Keywords')]:
        if not directory.is_dir(): b.issue(10,label,'Directory missing'); continue
        files=[p for p in directory.rglob('*') if p.is_file() and not p.is_symlink()]
        b.size(10,label,sum(p.stat().st_size for p in files),'actual local file bytes',f'{len(files)} files; not physical disk allocation')
    try:
        import aes_key_protection as a
        for label,directory in [('protected_AES_shares',a.SHARES_DIR),('AES_key_metadata',a.WRAPPED_DIR)]:
            files=[p for p in Path(directory).rglob('*') if p.is_file() and not p.is_symlink()]
            b.size(10,label,sum(p.stat().st_size for p in files),'actual local file bytes',f'{len(files)} files')
    except Exception as e:b.issue(10,'AES share inventory',type(e).__name__)

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--patients',nargs='+',default=['1402cab0']); ap.add_argument('--doctor',default='D001'); ap.add_argument('--repeats',type=int,default=3); ap.add_argument('--cloud',action='store_true'); ap.add_argument('--write-audit',action='store_true'); ap.add_argument('--out',type=Path); ap.add_argument('--warmups',type=int,default=0); ap.add_argument('--first-request',action='store_true',help='Single fresh-process first request; excludes imports before pipeline timer'); args=ap.parse_args()
    require(args.repeats>0,'Repeats must be positive'); require(args.warmups>=0,'Warmups must be nonnegative'); require(not args.first_request or (args.repeats==1 and args.warmups==0 and len(args.patients)==1),'First request requires one patient, one repeat, zero warmups'); require(not args.write_audit or args.cloud,'--write-audit requires --cloud')
    b=Bench(); stamp=datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')+'_'+uuid.uuid4().hex[:6]; out=args.out or DATA/'FinalSystemBenchmark'/stamp
    failures=0
    for i in range(args.warmups+args.repeats):
        warm=i<args.warmups
        b.iteration=i+1 if warm else i-args.warmups+1
        label='warmup' if warm else ('first_request' if args.first_request else ('steady_state' if args.warmups else 'unwarmed'))
        for j,pid in enumerate(args.patients):
            b.context=f'{label}_patient_{j+1}_{"cloud" if args.cloud else "local"}'
            row_start,size_start=len(b.rows),len(b.sizes)
            print(f'{label}: run {b.iteration}/{args.warmups if warm else args.repeats}, patient {j+1}/{len(args.patients)}',flush=True)
            try:local_access(b,pid,args.doctor,args.cloud,args.write_audit)
            except (Exception,SystemExit) as e:
                import traceback
                frame=traceback.extract_tb(e.__traceback__)[-1]
                detail=type(e).__name__+f' at {Path(frame.filename).name}:{frame.lineno}'
                if isinstance(e,KeyError): detail+=f'; missing key: {str(e)[:100]}'
                elif isinstance(e,RuntimeError): detail+=': '+str(e)[:200]
                b.issue('pipeline','access',detail)
                failures+=1
                del b.rows[row_start:]
                del b.sizes[size_start:]
            b.export(out)
    b.context='inventory'; b.iteration=0; inventory(b)
    for op,reason in [('independent_VSS_and_MPC','Included inside Setup/KeyGen; separate API not verified'),('S3_put_and_Fabric_register','Not run: requires isolated test record creation'),('physical_Fabric_ledger_growth','Requires peer volume baseline and isolated transaction series'),('attribute_and_committee_sweep','Fixed validated access profile and committee; real pairing benchmark separate'),('AES_key_protection_creation','Existing protected shares reused; no key material overwritten')]:b.issue('limitations',op,reason)
    if not args.cloud:b.issue(7,'cloud_operations','Enable --cloud to measure reads')
    if not args.write_audit:b.issue(7,'audit_write','Enable --cloud --write-audit on research test network only')
    b.export(out); (out/'environment.json').write_text(json.dumps(dict(python=sys.version,platform=platform.platform(),repeats=args.repeats,warmups=args.warmups,first_request=args.first_request,failed_requests=failures,p95_method='nearest rank',patients=len(args.patients),cloud=args.cloud,audit_writes=args.write_audit,implementation='distributed algebraic research prototype; not real BLS12-381 timing',total_definition='instrumented pipeline excluding initial backend imports, including client initialization, measurement and AES re-encryption overhead; phase 9 rows are aggregates, not additive'),indent=2)); print('Results:',out); return 1 if failures or not any(r['phase']==9 and not r['cohort'].startswith('warmup_') for r in b.rows) else 0

if __name__=='__main__':sys.exit(main())

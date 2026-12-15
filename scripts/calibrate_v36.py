"""Apply the V3.6 experimental threshold to the V3.5 trained model.
Run from project root after retraining, then rerun evaluation.
"""
from pathlib import Path
import json,re
threshold=1.5
p=Path('ml/model.txt'); s=p.read_text(); s,n=re.subn(r'^reject_thr .+$',f'reject_thr {threshold}',s,flags=re.M); assert n==1; p.write_text(s)
p=Path('core/cs_model_data.h'); s=p.read_text(); s,n=re.subn(r'(,\s*\n\s*)[0-9.eE+-]+(\s*\n};)',rf'\g<1>{threshold}\g<2>',s); assert n==1; p.write_text(s)
p=Path('ml/model_report.json'); d=json.loads(p.read_text()); d['original_reject_thr']=d['reject_thr']; d['reject_thr']=threshold; d['val_fraction_above_reject']=None; d['calibration_note']='Experimental threshold selected using synthetic continuous-session sweep; original normal validation fraction not recomputed.'; p.write_text(json.dumps(d,indent=2)+'\n')

from flask import Flask, request, make_response
import datetime
import json
import os

BASE_DIR = os.path.dirname(__file__)

DETECTORS_FILE = os.path.join(BASE_DIR, 'detectors.py')
DB_FILE = os.path.join(BASE_DIR, 'db.py')

# initialize DB path from env or default
DB_PATH = os.environ.get('HONEYPOT_DB', '/var/log/honeypot/requests.db')

# import local modules (they should be in the same directory)
from detectors import is_malicious
from db import init_db, insert_log

app = Flask(__name__)

# ensure DB initialized
init_db(DB_PATH)

def log_and_detect(req):
    # collect all inputs
    try:
        body = req.get_data(as_text=True)
    except Exception:
        body = ''
    try:
        headers = dict(req.headers)
    except Exception:
        headers = {}

    inputs = {}
    # query params
    for k, v in req.args.items():
        inputs[f'GET:{k}'] = v
    # form data
    for k, v in req.form.items():
        inputs[f'POST:{k}'] = v
    # json
    try:
        j = req.get_json(silent=True)
        if isinstance(j, dict):
            for k, v in j.items():
                inputs[f'JSON:{k}'] = str(v)
    except Exception:
        pass
    # headers that may contain payloads
    inputs['HEADER:User-Agent'] = headers.get('User-Agent','')
    inputs['BODY'] = body

    result = is_malicious(inputs)

    entry = {
        'ts': datetime.datetime.utcnow().isoformat(),
        'src_ip': req.remote_addr,
        'method': req.method,
        'uri': req.full_path,
        'headers': json.dumps(headers),
        'body': body,
        'score': result.get('score',0),
        'matched': result.get('matched', []),
        'malicious': result.get('malicious', False)
    }
    insert_log(entry, path=DB_PATH)
    return result, entry

# deceptive response generator
def deceptive_response(path):
    html = f"""
    <html>
      <head><title>Welcome</title></head>
      <body>
        <h1>Welcome to the Sample Application</h1>
        <p>You requested: {path}</p>
        <form method=post action="/login">
          <label>Username: <input name=username></label><br>
          <label>Password: <input name=password type=password></label><br>
          <button type=submit>Login</button>
        </form>
      </body>
    </html>
    """
    return html

@app.route('/', defaults={'path': ''}, methods=['GET','POST','PUT','DELETE','OPTIONS'])
@app.route('/<path:path>', methods=['GET','POST','PUT','DELETE','OPTIONS'])
def catch_all(path):
    result, entry = log_and_detect(request)

    if entry['malicious']:
        print('ALERT: malicious request from', entry['src_ip'], 'score=', entry['score'], 'matched=', entry['matched'])

    resp = make_response(deceptive_response(request.path), 200)
    resp.headers['Content-Type'] = 'text/html'
    return resp

if __name__ == '__main__':
    port = int(os.environ.get('HONEYPOT_PORT', 8080))
    app.run(host='0.0.0.0', port=port, debug=False)

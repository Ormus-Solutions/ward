# Connect Wazuh

Use a separate existing Wazuh installation and a saved Ward workspace. These steps use the
`sandbox` workspace from the [quick start](../README.md). Run the commands as the operator with
the virtual environment active. Stop any earlier foreground Ward process for this workspace.

The indexer reader needs permission to search the alert indices. An optional separate manager reader
can list agent names and status. Provision read-only identities through your own administrator.
See the [indexer API examples](https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html)
and [manager API guide](https://documentation.wazuh.com/current/user-manual/api/getting-started.html).

## Configure one organization

```sh
umask 077
reader="${WARD_CRED:-$HOME/.credentials/ormus-ward}/horus/sandbox/wazuh"
mkdir -p "$reader"
chmod 700 "$reader"
```

Create `config.json` in that directory. Replace both example origins and usernames.
Omit the entire manager entry for indexer-only collection.

```json
{
  "indexer": {"url": "https://indexer.example.org:9200", "username": "alerts-reader"},
  "manager": {"url": "https://manager.example.org:55000", "username": "inventory-reader"}
}
```

Provision `indexer.txt` and, if enabled, `manager.txt` in the same directory through your secret
manager. Each contains only that reader's password, belongs to the service account and has mode 600.
Keep passwords out of URLs, command arguments, environment files and Git.

Use HTTPS origins whose hostnames match the certificates. For a private CA, provision trusted CA
certificates in PEM format as `indexer-ca.pem` and `manager-ca.pem`. Otherwise the system trust store
is used. The client verifies the server certificate and rejects redirects.

## Check collection

```sh
python3 -I scripts/horus.py --org sandbox sync
python3 -I scripts/horus.py --org sandbox report
python3 -I scripts/horus.py --org sandbox --port 8766 run --wazuh
```

Open the [workspace](http://127.0.0.1:8766/). Check the collection timestamp and the list of
coverage gaps. The reader polls once a minute, imports level 10+ alerts and keeps counts for
all levels. It requests classification fields, timestamps and machine names. Imported cases use
rule IDs. The optional inventory collects machine status independently of per-machine heartbeats.

Names must be unique identifiers of up to 63 ASCII letters, digits, underscores, dots or hyphens,
starting with a letter or digit. A failed query, incomplete response or invalid inventory stops
the transaction. Check the credentials, certificates, names and endpoint health before retrying.
The previous successful cursor is retained. Keep a separate monitor for the Ward host.

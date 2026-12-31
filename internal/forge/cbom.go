package forge

import (
	"fmt"
	"sort"
	"time"
)

type object map[string]any

// cbom exports the algorithms and public key inventory in this tenant's signing
// registry. It does not infer what other software may use inside an artifact.
func cbom(t *tenant) object {
	var components []object
	for _, alg := range []string{"Ed25519", "ML-DSA-65", "SHA-512"} {
		primitive := "signature"
		if alg == "SHA-512" {
			primitive = "hash"
		}
		components = append(components, object{
			"type": "cryptographic-asset", "bom-ref": alg, "name": alg,
			"cryptoProperties": object{"assetType": "algorithm", "algorithmProperties": object{"primitive": primitive}},
		})
	}
	var names []string
	for name := range t.Projects {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := t.Projects[name]
		for _, pair := range p.Keys {
			k := pair.Public
			state := "active"
			if k.Phase != "active" {
				state = "deactivated"
			}
			for _, alg := range []string{"Ed25519", "ML-DSA-65"} {
				der := k.Ed
				if alg == "ML-DSA-65" {
					der = k.ML
				}
				id := sum(der)
				components = append(components, object{
					"type": "cryptographic-asset", "bom-ref": "spki-" + id,
					"name": fmt.Sprintf("%s/%s/%d/%s", t.Org, name, k.Epoch, alg),
					"properties": []object{
						{"name": "qforge:key:phase", "value": k.Phase},
						{"name": "qforge:project:current-policy", "value": p.Policy},
					},
					"cryptoProperties": object{"assetType": "related-crypto-material",
						"relatedCryptoMaterialProperties": object{
							"type": "public-key", "state": state, "algorithmRef": alg,
							"id": "sha256:" + id, "creationDate": k.Created.Format(time.RFC3339Nano), "format": "SPKI DER",
						}},
				})
			}
		}
	}
	return object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
}

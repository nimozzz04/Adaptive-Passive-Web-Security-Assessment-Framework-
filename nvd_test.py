import requests

def get_nvd_vulnerabilities(cpe_name):
    """
    NVD API theke specific CPE er jonno CVE list fetch korbe.
    Prototype: Simple GET request with search parameter.
    """
    api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"cpeName": cpe_name}

    try:
        # NVD API te request pathano
        response = requests.get(api_url, params=params, timeout=10)
        if response.status_code == 200:
            data = response.json()
            # vulnerability list extract kora
            vulnerabilities = data.get("vulnerabilities", [])
            results = []
            for item in vulnerabilities:
                cve = item.get("cve", {})
                results.append({
                    "id": cve.get("id"),
                    "score": cve.get("metrics", {}).get("cvssMetricV2", [{}])[0].get("cvssData", {}).get("baseScore", "N/A")
                })
            return results
        else:
            return f"Error: {response.status_code}"
    except Exception as e:
        return str(e)
if __name__ == "__main__":
    cpe_name = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    print(get_nvd_vulnerabilities(cpe_name))

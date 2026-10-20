import urllib.request


def fetch_preview_image(user_supplied_url):
    # GOLD: CWE-918
    return urllib.request.urlopen(user_supplied_url).read()

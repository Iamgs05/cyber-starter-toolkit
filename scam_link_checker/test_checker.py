from checker import check_url

def test_safe():
    assert check_url("https://www.google.com")[0] < 2

def test_scam():
    assert check_url("http://usps-package-update.xyz/verify")[0] >= 5

def test_ip():
    assert check_url("http://192.168.1.10/login")[0] >= 3

if __name__ == "__main__":
    test_safe(); test_scam(); test_ip(); print("All tests passed")

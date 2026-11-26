import requests
import zipfile
import io
import os

def download_and_extract(url, file_name):
    # Downloads a ZIP file from the given URL and extracts it to the specified file name.
    response = requests.get(url)
    if response.status_code == 200:
        with zipfile.ZipFile(io.BytesIO(response.content)) as zip_ref:
            zip_ref.extractall(file_name)
        print(f"Downloaded and extracted {file_name} successfully.")
    else:
        print(f"Failed to download the file. Status code: {response.status_code}")


if __name__ == "__main__":
    # URL of the ZIP file containing the relationships data
    print("Initializing MITRE Dataset Downloads...\n")
    
    # Official URLs for the latest production datasets
    CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
    CAPEC_URL = "https://capec.mitre.org/data/archive/capec_latest.zip"
    
    # Download them
    download_and_extract(CWE_URL, "cwec_data")
    print("-" * 50)
    download_and_extract(CAPEC_URL, "capec_data")

    def cwe_success():
        # Check if the CWE XML file is present in the current directory
        return os.path.isdir("cwec_data")
    
    def capec_success():
        # Check if the CAPEC XML file is present in the current directory
        return os.path.isdir("capec_data")
    
    if cwe_success() and capec_success():
        # Final confirmation message
        print("\nBoth XML datasets are sitting directly in your folder. \nYou are ready to run your analyzer script!")
    else:
        # If something went wrong, we can print a message to check the folder
        print("Validation failed: expected output folders were not found.")
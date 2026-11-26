"""CWE Analysis module for identifying missing links between CWE and CAPEC."""

import os
import xml.etree.ElementTree as ET
import pandas as pd 

def parse_capec(capec_file):
    # Open XML file and get top level element
    tree = ET.parse(capec_file)
    root = tree.getroot()

    # Keeps only the tag name after the '}'
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    edges = []

    #Looks at every CAPEC pattern
    for attack_pattern in root.findall('.//Attack_Pattern'):
        capec_id = attack_pattern.get('ID')

        #Finds all related CWEs for the specific attack pattern
        related_weaknesses = attack_pattern.findall('.//Related_Weakness')

        #If it has a related CWE, adds to edges list
        if related_weaknesses:
            for related in attack_pattern.findall('.//Related_Weakness'):
                cwe_id = related.attrib.get('CWE_ID')
                edges.append((capec_id, cwe_id))
        #If no related weakness, adds CAPEC ID with "Missing" as CWE ID
        else: 
            edges.append((capec_id, "Missing"))
    
    return pd.DataFrame(edges, columns=['CAPEC_ID', 'CWE_ID'])

def parse_cwe(cwe_file):
    # Open XML file and get top level element
    tree = ET.parse(cwe_file)
    root = tree.getroot()

    # Keeps only the tag name after the '}'
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    cwe_ids = []

    #Looks at every CWE weakness
    for weakness in root.findall('.//Weakness'):
        cwe_id = weakness.get('ID')
        cwe_name = weakness.get('Name')
        cwe_status = weakness.get('Status')
        cwe_abstraction = weakness.get('Abstraction')

        cwe_description = weakness.get('Description')
        if not cwe_description:
            desc_el = weakness.find('Description')
            cwe_description = desc_el.text if desc_el is not None else ""

        cwe_background_details = weakness.get('Background Details')
        bg_el = weakness.find('Background_Details')
        if bg_el is not None:
            bg_text = "".join(bg_el.itertext()).strip()
            cwe_background_details = " ".join(bg_text.split())
        else:
            cwe_background_details = ""
        
        cve_id = weakness.find('.//Observed_Examples/Observed_Example/Reference')
        if cve_id is not None:
            cve_id = cve_id.text

        cwe_ids.append((cwe_id, cwe_name, cwe_status, cwe_abstraction, cwe_description, cwe_background_details, cve_id))

    return cwe_ids


def missing_link(cwe_file, capec_file):
    #Checks which CWEs are not linked to any CAPECs
    
    linked_cwes = []
    unlinked_cwes = []
    all_cwe_list = []

    cwe_ids = parse_cwe(cwe_file)
    capec_df = parse_capec(capec_file)


    for cwe in capec_df['CWE_ID']:
        if cwe != "Missing":
            linked_cwes.append(str(cwe))
    
    for cwes in cwe_ids:
        cwe_id = str(cwes[0]).strip()

        all_cwe_list.append(cwes)

        if cwe_id not in linked_cwes:
            unlinked_cwes.append(cwes)

    unlinked_dataframe = pd.DataFrame(unlinked_cwes, columns=['CWE_ID', 'Name', 'Status', 'Abstraction', 'Description', 'Background Details', 'CVE'])
    all_dataframe = pd.DataFrame(all_cwe_list, columns=['CWE_ID', 'Name', 'Status', 'Abstraction', 'Description', 'Background Details', 'CVE'])

    unlinked_dataframe = unlinked_dataframe[unlinked_dataframe['Status'].str.strip().str.lower() != 'deprecated']

    return unlinked_dataframe, all_dataframe

if __name__ == "__main__":
    cwe_file = './raw_data/cwec_data/cwec_v4.20.xml'
    capec_file = './raw_data/capec_data/capec_v3.9.xml'

    unlinked_df, all_df = missing_link(cwe_file, capec_file)
    folder_name = "cwe_analysis_results"

    # If folder doesn't exist, create it
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)

    unlinked_file_path = os.path.join(folder_name, 'unlinked_cwes.csv')
    print(f"Number of CWEs not linked to any CAPECs: {len(unlinked_df)}")
    unlinked_df.to_csv(unlinked_file_path, index=False)

    all_file_path = os.path.join(folder_name, 'all_cwes.csv')
    print(f"Number of total CWEs: {len(all_df)}")
    all_df.to_csv(all_file_path, index=False)



  
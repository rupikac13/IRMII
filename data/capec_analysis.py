import os
import xml.etree.ElementTree as ET
import pandas as pd

# Parses the CAPEC XML file and returns a DataFrame with relevant information

def capecs_list(capec_file):
    # Open XML file and get top level element
    tree = ET.parse(capec_file)
    root = tree.getroot()

    # Keeps only the tag name after the '}'
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    capec_list = []

    for capec in root.findall('.//Attack_Pattern'):
        capec_id = capec.get('ID')
        capec_list.append(capec_id)

    return pd.DataFrame(capec_list, columns=['CAPEC_ID'])


     #Creates a CSV file with all CAPECs
if __name__ == "__main__":
    capec_file = 'raw_data/capec_data/capec_v3.9.xml'
    df = capecs_list(capec_file)  

    folder_name = 'capec_analysis_results'

    #If folder doesn't exist, create it
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)

    #Create a folder for the missing CWE mapping results
    file_path = os.path.join(folder_name, 'all_capecs.csv')

    print(f"Total CAPECs found: {len(df)}")
    df.to_csv(file_path, index=False)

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
            edges.append((capec_id, ""))
    
    return pd.DataFrame(edges, columns=['CAPEC_ID', 'CWE_ID'])

# Creates a CSV file with all CAPECs and their related CWEs, including those with missing CWE links
if __name__ == "__main__":
        capec_file = 'raw_data/capec_data/capec_v3.9.xml'   
        df = parse_capec(capec_file)
        missing_cwe_df = df[df['CWE_ID'] == ""]


        folder_name = 'capec_analysis_results'
        

        #If folder doesn't exist, create it
        if not os.path.exists(folder_name):
            os.makedirs(folder_name)

        #Create a folder for the CWE mapping results
        file_path = os.path.join(folder_name, 'capec_cwe_mapping.csv')

        print(f"Number of CAPECs missing a CWE link: {len(missing_cwe_df)}")


        df.to_csv(file_path, index=False)


# Creates a CSV file with information about CAPECs that have missing CWE links
def capec_details(capec_file):
    # Parses the CAPEC XML file and returns a DataFrame with relevant information
    tree = ET.parse(capec_file)
    root = tree.getroot()

    # Keeps only the tag name after the '}'
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    capec_missing = []

    for attack_pattern in root.findall('.//Attack_Pattern'):       
        related_weaknesses = attack_pattern.findall('.//Related_Weakness')
 
        if not related_weaknesses:
            capec_id = attack_pattern.get('ID')
            cwe_id = "Missing"

            capec_name = attack_pattern.get('Name') or "No name available"
            capec_status = attack_pattern.get('Status') or "No status available"

            # Extract the description of the attack pattern, if it exists
            capec_description = attack_pattern.find('.//Description')
            if capec_description is not None:
                capec_description = capec_description.text
            else:
                capec_description = "No description available"

            # Extract the likelihood of attack pattern, if it exists
            capec_likelihood_of_attack = attack_pattern.find('.//Likelihood_Of_Attack')
            if capec_likelihood_of_attack is not None:
                capec_likelihood_of_attack = capec_likelihood_of_attack.text
            else:
                capec_likelihood_of_attack = "No likelihood of attack available"

            # Extract the typical severity of the attack pattern, if it exists
            capec_typical_severity = attack_pattern.find('.//Typical_Severity')
            if capec_typical_severity is not None:
                capec_typical_severity = capec_typical_severity.text
            else:
                capec_typical_severity = "No typical severity available"

                    
            capec_missing.append((capec_id, cwe_id,capec_name, capec_status, capec_description, capec_likelihood_of_attack, capec_typical_severity))

    return pd.DataFrame(capec_missing, columns=['CAPEC_ID', 'CWE_ID','CAPEC_Name', 'CAPEC_Status', 'CAPEC_Description', 'CAPEC_Likelihood_Of_Attack', 'CAPEC_Typical_Severity'])
    
if __name__ == "__main__":
    capec_file = 'raw_data/capec_data/capec_v3.9.xml'
    df = capec_details(capec_file)
    folder_name = 'capec_analysis_results'

    #If folder doesn't exist, create it
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)

    file_path = os.path.join(folder_name, 'missing_cwe_details.csv')

    df.to_csv(file_path, index=False)


def need_cwe(capec_file):
    tree = ET.parse(capec_file)
    root = tree.getroot()

    # Keeps only the tag name after the '}'
    for el in root.iter():
        if '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]

    not_deprecated = []

    for attack_pattern in root.findall('.//Attack_Pattern'):       
        related_weaknesses = attack_pattern.findall('.//Related_Weakness')
 
        if not related_weaknesses:
            capec_id = attack_pattern.get('ID')
            cwe_id = "Missing"

            capec_name = attack_pattern.get('Name') or "No name available"
            capec_status = attack_pattern.get('Status') or "No status available"

            if capec_status != "Deprecated":
            # Extract the description of the attack pattern, if it exists
                capec_description = attack_pattern.find('.//Description')
                if capec_description is not None:
                    capec_description = capec_description.text
                else:
                    capec_description = "No description available"

                # Extract the likelihood of attack pattern, if it exists
                capec_likelihood_of_attack = attack_pattern.find('.//Likelihood_Of_Attack')
                if capec_likelihood_of_attack is not None:
                    capec_likelihood_of_attack = capec_likelihood_of_attack.text
                else:
                    capec_likelihood_of_attack = "No likelihood of attack available"

                # Extract the typical severity of the attack pattern, if it exists
                capec_typical_severity = attack_pattern.find('.//Typical_Severity')
                if capec_typical_severity is not None:
                    capec_typical_severity = capec_typical_severity.text
                else:
                    capec_typical_severity = "No typical severity available"

                    
                not_deprecated.append((capec_id, cwe_id,capec_name, capec_status, capec_description, capec_likelihood_of_attack, capec_typical_severity))

    return pd.DataFrame(not_deprecated, columns=['CAPEC_ID', 'CWE_ID','CAPEC_Name', 'CAPEC_Status', 'CAPEC_Description', 'CAPEC_Likelihood_Of_Attack', 'CAPEC_Typical_Severity'])
    
if __name__ == "__main__":
    capec_file = 'raw_data/capec_data/capec_v3.9.xml'
    df = need_cwe(capec_file)
    folder_name = 'capec_analysis_results'

    #If folder doesn't exist, create it
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)

    file_path = os.path.join(folder_name, 'need_cwe.csv')

    df.to_csv(file_path, index=False)

    print (f"Number of CAPECs missing a link (non-deprecated): {len(df)}")
    print(f"Your data has been saved!")

     

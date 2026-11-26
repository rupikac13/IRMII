import os
import pandas as pd

def missing_link(kev_file):
    # Read CSV files
    kev_df = pd.read_excel(kev_file, dtype=str)

    # Get all unlinked KEVs
    unlinked_kevs = []
    
    for kev in kev_df['CWE Explained']:
        if pd.isna(kev) or str(kev).strip() == "":
            unlinked_kevs.append(kev)

    return pd.DataFrame(unlinked_kevs, columns=["KEVS", "CWEs", "Vendor", "Product", "Date Added", ""])



if __name__ == "__main__":
    kev_file = 'raw_data/kev_data/kev_data.xlsx'
    df = missing_link(kev_file)
    folder_name = "kev_analysis_results"

    #If folder doesn't exist, create it
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)

    file_path = os.path.join(folder_name, 'kev_unlinked.csv')
    print(f"Number of KEVs not linked to any CWEs: {len(df)}")

    df.to_csv("kev_unlinked.csv", index=False)

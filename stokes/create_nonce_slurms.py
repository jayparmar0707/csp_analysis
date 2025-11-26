import os
import argparse
    
def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input_dir", type=str, required=True)
    parser.add_argument("--output_dir", type=str, required=True)
    parser.add_argument("--output_csv_dir", type=str, required=True)
    return parser.parse_args()

def main():
    args = parse_args()
    input_dir = args.input_dir
    output_dir = args.output_dir
    output_csv_dir = args.output_csv_dir

    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(output_csv_dir, exist_ok=True)

    input_files = [os.path.join(input_dir, file) for file in os.listdir(input_dir) if file.endswith(".csv")]
    input_len = len(input_files)

    for i, input_file in enumerate(input_files):
        output_file = os.path.join(output_dir, f"{os.path.basename(input_file).split('.')[0]}.slurm")
        output_csv = os.path.join(output_csv_dir, f"{os.path.basename(input_file).split('.')[0]}_nonce_check.csv")
        text = f"""#!/bin/bash
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=4
#SBATCH --time=00:30:00
#SBATCH --job-name=CSP-Project
#SBATCH --output=tranco1m_nonce_outputs/{os.path.basename(input_file).split('.')[0]}_slurm_%j.out
#SBATCH --error=tranco1m_nonce_errors/{os.path.basename(input_file).split('.')[0]}_slurm_%j.err

echo "Starting Nonce spotcheck for {os.path.basename(input_file)}"
python ./nonce/nonce_spotcheck.py \
  --csv {input_file} \
  --out {output_csv} 
  
echo "Nonce spotcheck for {os.path.basename(input_file)} completed"
        """
        with open(output_file, "w") as f:
            f.write(text)


if __name__ == "__main__":
    main()
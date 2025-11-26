#!/bin/bash
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=4
#SBATCH --time=00:30:00
#SBATCH --job-name=CSP-Project
#SBATCH --output=tranco1m_nonce_outputs/tranco1m_chunk_014_urls_with_csp_slurm_%j.out
#SBATCH --error=tranco1m_nonce_errors/tranco1m_chunk_014_urls_with_csp_slurm_%j.err

echo "Starting Nonce spotcheck for tranco1m_chunk_014_urls_with_csp.csv"
python ./nonce/nonce_spotcheck.py   --csv ./tranco1m_csps/tranco1m_chunk_014_urls_with_csp.csv   --out ./tranco1m_nonce_checks/tranco1m_chunk_014_urls_with_csp_nonce_check.csv 
  
echo "Nonce spotcheck for tranco1m_chunk_014_urls_with_csp.csv completed"
        
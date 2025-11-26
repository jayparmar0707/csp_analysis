#!/bin/bash
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=4
#SBATCH --time=00:30:00
#SBATCH --job-name=CSP-Project
#SBATCH --output=tranco1m_outputs/tranco1m_chunk_019_slurm_%j.out
#SBATCH --error=tranco1m_errors/tranco1m_chunk_019_slurm_%j.err

echo "Starting CSP filter pipeline for tranco1m_chunk_019.csv"
python ./pipeline/filter_csp_urls.py   --input ./input/tranco1m/tranco1m_chunk_019.csv   --output ./tranco1m_csps/tranco1m_chunk_019_urls_with_csp.csv   --concurrency 64
echo "CSP filter pipeline for tranco1m_chunk_019.csv completed"
        
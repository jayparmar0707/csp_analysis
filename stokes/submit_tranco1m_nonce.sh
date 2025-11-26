#!/bin/bash
# This script submits all .slurm jobs in the slurm_scripts directory

echo "Submitting all SLURM jobs..."
for file in ./tranco1m_nonce_slurms/*.slurm; do
    echo "Submitting $file"
    sbatch "$file"
done

echo "All jobs submitted!"
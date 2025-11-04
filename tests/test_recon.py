import pytest
from recon_lib.scanner import EnhancedNetworkReconPipeline

def test_pipeline_instantiation():
    """Test if the EnhancedNetworkReconPipeline class can be instantiated"""
    pipeline = EnhancedNetworkReconPipeline(target="localhost")
    assert pipeline.target == "localhost"
    assert pipeline.scan_mode == "standard"
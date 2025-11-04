import pytest
from unittest.mock import patch
from recon import main

def test_main_help():
    """Test if the main function runs with --help"""
    with patch('sys.argv', ['recon.py', '--help']):
        with pytest.raises(SystemExit) as e:
            main()
        assert e.type == SystemExit
        assert e.value.code == 0
# -*- coding: utf-8 -*-
#
# QuackS7 - S7comm MC7 completion import smoke tests.
#

import unittest

from quacks7.s7comm import session
from quacks7.s7comm.functions import block_download, block_list


class S7commCompletionSmokeTest(unittest.TestCase):

    def test_session_transfer_state_symbols_are_importable(self):
        self.assertTrue(hasattr(session, "S7Session"))
        self.assertTrue(hasattr(session, "PendingDownload"))
        self.assertTrue(hasattr(session, "PendingActivationState"))
        self.assertTrue(hasattr(session, "DEFAULT_PDU_LENGTH"))

    def test_block_download_symbols_are_importable(self):
        symbols = (
            "REQUEST_DOWNLOAD_FUNCTION",
            "DOWNLOAD_BLOCK_FUNCTION",
            "DOWNLOAD_ENDED_FUNCTION",
            "BlockDownloadError",
            "DownloadBlockAckDataError",
            "DownloadEndedAckDataError",
            "RequestDownloadParam",
            "decode_request",
            "encode_response",
            "handle",
        )
        for name in symbols:
            self.assertTrue(hasattr(block_download, name), name)

    def test_block_list_symbols_are_importable(self):
        symbols = (
            "BLOCK_LIST_FG",
            "BLOCK_LIST_SUBFUNC_LIST",
            "BLOCK_LIST_SUBFUNC_INFO",
            "BLOCK_LIST_SUBFUNC_BLOCK_INFO",
            "BLOCK_INFO_RECORD_SIZE",
            "BlockListError",
            "ASCII_TYPE_MAP",
            "MC7_ASCII_TYPE_MAP",
            "TYPE_MC7_ASCII_MAP",
            "encode_block_info_request",
            "decode_block_info_request",
            "handle_block_info",
        )
        for name in symbols:
            self.assertTrue(hasattr(block_list, name), name)

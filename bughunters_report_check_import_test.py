# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Basic import test for bughunters_report_check."""

from absl.testing import absltest
import bughunters_report_check


class ImportTest(absltest.TestCase):

  def test_import(self):
    self.assertIsNotNone(bughunters_report_check)


if __name__ == "__main__":
  absltest.main()

from re import search
from setuptools import setup
import setup_translate

pkg = 'SystemPlugins.SatipClient'
with open('SatipClient/__init__.py', encoding='utf-8') as f:
    version = search(r'__version__ = "([^"]+)"', f.read()).group(1)  # The version is only kept there.

setup(name='enigma2-plugin-systemplugins-satipclient',
       version=version,
       description="Setup of SAT>IP servers as virtual tuners",
       package_dir={pkg: 'SatipClient'},
       packages=[pkg],
       package_data={pkg: ['*.png', '*.xml', 'locale/*/LC_MESSAGES/*.mo']},
       cmdclass=setup_translate.cmdclass,  # for translation
      )

from cryptography.fernet import Fernet
import os

def load_key():
      return open("key.key", "rb").read()

def decrypt_file(file, key):
      f = Fernet(key)
      with open(file, "rb") as file:
              data = file.read()
              decrypted_data = f.decrypt(data)
      with open(file, "wb") as file:
               file.write(decrypted_data)

def find_files(directory):
      list = []
      for root, _, files in os.walk(directory):
            for name in files:
                  full_path = os.path.join(root, name)
                  if name != "ransomware.py" and not name.endswith(".key"):
                     list.append(full_path)
      return list

def main():
      key = load_key()
      files = find_files("test_files")
      for file in files:
            decrypt_file(file, key)
      print("Successful file recovery!")

if __name__ == "__main__":
      main()
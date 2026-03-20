import pandas as pd

df = pd.read_csv("data/DrDoS_DNS.csv")

print("Unique Labels:")
print(df["label"].unique())
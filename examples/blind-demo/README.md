# Data Shield demo dataset

Every row in `customers.csv` is synthetic: the names, cities and email
addresses are made up (emails use the reserved `mail.example` domain), and no
row describes a real person. The file has 40 rows and one table, `customers`
(`id`, `first_name`, `last_name`, `city`, `email`, `plan`, `orders`).

Data Shield (`saiife blind`) runs on Linux and needs a Data Shield setup
first: loading a dataset needs root, and asking needs a cloud key. See
`saiife blind status`. These files are in the saiife source repository; an
installed binary does not ship them.

## Load it

From the saiife repository root:

```sh
sudo saiife blind data add --dataset demo \
  --file examples/blind-demo/customers.csv \
  --accept-guesses \
  --users "$(id -un)" \
  --entity customers:id:first_name+last_name:city:customer:kunde
```

`--users` lists who may ask the dataset (here: you; root and admins are
refused unless listed). `--accept-guesses` keeps the classifier's guess for every column, and
`--entity` tells Data Shield that a customer is named by first and last name.

## Ask three questions

```sh
saiife blind ask --dataset demo "How many customers do we have?"
saiife blind ask --dataset demo "How many customers are on the pro plan?"
saiife blind ask --dataset demo "How many orders did customers in Testville place?"
```

The cloud planner sees only stand-ins for names and emails. The answer is
computed locally and checked before you see it.

## Remove it

```sh
saiife blind data rm --dataset demo
```

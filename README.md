# Social Media Impersonation Scanner

## Modules

1. argparse : handles CLI arguments 
2. logging : for saving progress/errors into a log file
3. sys : for console interactios
4. json, csv : export results
5. namedtuple : define a lightweight structure for each rofile
6. datetime : timestamp and age calculations
7. typing : for type hints
8. dotenv & os : load env variables 
9. re
10. subprocess
11. socket
12. whois (python-whois) : performs WHOIS lookups for linked domains
13. Levenshtein : computes similarity between usernames, names, and bios

## Website Scrapping using curl


## Platforms Suppport : API (Upgradation)

1. Twitter
2. Instagram

## Arguments in CLI

--username
--platform
--mock
--output
--top
-v / --verbose


Example:
```
python scanner.py profile --username elonmusk --platform twitter --mock

python scanner.py profile --username elonmusk --platform twitter 

python scanner.py profile --username elonmusk --platform twitter --output results.json
```

## Levenshtein Similarity 

A library that measures how similar two strings are (edit distance)
It can give an output of either 0 (Different) or 1 (Identical)

## Logging Configuration

It saves all the logs in scanner.log

## Profile

1. Username
2. Name
3. Bio
4. Followers, Following
5. Account age days
6. Verified
7. Linked domains (extracted via regex)
8. WHOIS information (domain age, registrar, contact emails)


## Platform Fetcher

- fetch_profiles_for_platform()


## Similarity Calculation
Compares two strings and return a score (0-1)

## Risk Scoring System

- calculate_risk_score()

1. Handle similarity
2. Name similarity
3. Bio similarity
4. Follower/Following anomaly
5. Account Age
6. Verification
7. WHOIS-based domain analysis 
    Flags suspicious domains that are:
        - Recently created (within 60 days)
        - Using privacy-protected registrars
        - Containing impersonation keywords (like “support”, “help”, “official”)


Example:
```
DEFAULT_WEIGHTS = {
    "HANDLE": 30,
    "NAME": 20,
    "BIO": 15,
    "FOLLOWER_ANOMALY": 15,
    "ACCOUNT_AGE": 10,
    "VERIFIED": 10
}
```

## Main Function

1. Extracts arguments (username, platform, etc.)
2. Calls fetch_profiles_for_platform() (mock or real)
3. For each suspect. it Calculates:
    a. Calculates similarity score
    b. Runs WHOIS lookups for linked domains
    c. Computes risk score
    d. Generates reasons for flagging
5. Sorts suspects by highest risk
6. Prints or exports results


## Output

### Files:
1. JSON
2. CSV

### Records:
1. Profile Details
2. Similarity Scores
3. Risk Score
4. WHOIS Data
5. Reasons for suspicion